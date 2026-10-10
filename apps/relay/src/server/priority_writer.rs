//! Apply stream priority before admitting bytes to QUIC's shared send buffer.
//!
//! QUIC's packet scheduler can only prioritize bytes already admitted. Independent
//! write_all tasks otherwise race for newly available connection-level credit,
//! leaving a high-priority stream empty while lower-priority writers refill it.
use bytes::Bytes;
use moqtail::model::error::StreamResetCode;
use moqtail::transport::connection::{TransportSendStream, TransportWriteError};
use std::{
  future::{Future, poll_fn},
  pin::pin,
  sync::{Arc, OnceLock},
  task::{Context, Poll},
};
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc, oneshot};

const QUANTUM: usize = 16 * 1024;
type Completion = Result<(), TransportWriteError>;

#[derive(Debug, Clone, Default)]
pub(crate) struct PriorityWriter {
  sender: Arc<OnceLock<mpsc::UnboundedSender<Write>>>,
}

#[derive(Debug)]
struct Write {
  stream: OwnedMutexGuard<TransportSendStream>,
  bytes: Bytes,
  priority: i32,
  done: oneshot::Sender<Completion>,
}

impl PriorityWriter {
  pub async fn write_all(
    &self,
    stream: Arc<Mutex<TransportSendStream>>,
    bytes: Bytes,
  ) -> Completion {
    self
      .write_all_locked(stream.lock_owned().await, bytes)
      .await
  }

  // A newly created stream reserves this guard before entering the stream map,
  // preventing another task from writing object bytes ahead of its header.
  pub async fn write_all_locked(
    &self,
    stream: OwnedMutexGuard<TransportSendStream>,
    bytes: Bytes,
  ) -> Completion {
    if bytes.is_empty() {
      return Ok(());
    }
    let priority = stream.priority()?;
    let (done, result) = oneshot::channel();
    let sender = self.sender.get_or_init(|| {
      let (tx, rx) = mpsc::unbounded_channel();
      tokio::spawn(run(rx));
      tx
    });
    sender
      .send(Write {
        stream,
        bytes,
        priority,
        done,
      })
      .map_err(|_| TransportWriteError::Other("priority writer stopped".into()))?;
    result
      .await
      .map_err(|_| TransportWriteError::Other("priority writer stopped".into()))?
  }
}

fn poll_write(
  writes: &mut [Write],
  cx: &mut Context<'_>,
) -> Poll<(usize, Result<usize, TransportWriteError>)> {
  // Stable ordering preserves round-robin order among equal priorities. A
  // flow-control-blocked high-priority stream must not block other streams.
  writes.sort_by_key(|w| std::cmp::Reverse(w.priority));
  for (index, write) in writes.iter_mut().enumerate() {
    if pin!(write.done.closed()).poll(cx).is_ready() {
      // Never allow subsequent object bytes or FIN to follow a truncated write.
      let _ = write.stream.reset(StreamResetCode::Cancelled.to_u64());
      return Poll::Ready((
        index,
        Err(TransportWriteError::Other("write cancelled".into())),
      ));
    }
    let count = write.bytes.len().min(QUANTUM);
    let future = write.stream.write(&write.bytes[..count]);
    // Partial write is cancellation safe: Pending accepted no bytes. Keeping the
    // stream guard retains per-stream order; the registered waker wakes run().
    if let Poll::Ready(result) = pin!(future).poll(cx) {
      return Poll::Ready((index, result));
    }
  }
  Poll::Pending
}

async fn run(mut rx: mpsc::UnboundedReceiver<Write>) {
  let mut writes = Vec::new();
  loop {
    if writes.is_empty() {
      let Some(write) = rx.recv().await else {
        break;
      };
      writes.push(write);
    }
    while let Ok(write) = rx.try_recv() {
      writes.push(write);
    }
    let (index, result) = tokio::select! {
      biased;
      Some(write) = rx.recv() => { writes.push(write); continue; }
      ready = poll_fn(|cx| poll_write(&mut writes, cx)) => ready,
    };
    let mut write = writes.remove(index);
    match result {
      Ok(0) => {
        let _ = write.done.send(Err(TransportWriteError::Other(
          "zero-length stream write".into(),
        )));
      }
      Ok(count) => {
        write.bytes = write.bytes.slice(count..);
        if write.bytes.is_empty() {
          let _ = write.done.send(Ok(()));
        } else {
          writes.push(write);
        }
      }
      Err(error) => {
        let _ = write.done.send(Err(error));
      }
    }
    // Give producers a chance to enqueue a newly available higher priority
    // object, rather than filling the whole QUIC window in one poll.
    tokio::task::yield_now().await;
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::Duration;
  use tokio::time::timeout;
  use wtransport::quinn;

  async fn pair(
    connection_window: u32,
    stream_window: u32,
  ) -> (quinn::Connection, quinn::Connection) {
    let identity = wtransport::Identity::self_signed(["localhost"]).unwrap();
    let mut tls = wtransport::tls::server::build_default_tls_config(identity);
    tls.alpn_protocols = vec![b"priority-test".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(
      quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let incoming = tokio::spawn(async move { endpoint.accept().await.unwrap().await.unwrap() });
    let mut tls = wtransport::tls::client::build_default_tls_config(
      Arc::new(wtransport::tls::rustls::RootCertStore::empty()),
      Some(Arc::new(
        wtransport::tls::client::NoServerVerification::new(),
      )),
    );
    tls.alpn_protocols = vec![b"priority-test".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
      quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport
      .receive_window(connection_window.into())
      .stream_receive_window(stream_window.into());
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let receiver = endpoint
      .connect_with(config, address, "localhost")
      .unwrap()
      .await
      .unwrap();
    (incoming.await.unwrap(), receiver)
  }

  async fn request(
    stream: quinn::SendStream,
    byte: u8,
    size: usize,
    priority: i32,
  ) -> (
    Write,
    oneshot::Receiver<Completion>,
    Arc<Mutex<TransportSendStream>>,
  ) {
    stream.set_priority(priority).unwrap();
    let stream = Arc::new(Mutex::new(TransportSendStream::Quic(stream)));
    let (done, result) = oneshot::channel();
    (
      Write {
        stream: stream.clone().lock_owned().await,
        bytes: Bytes::from(vec![byte; size]),
        priority,
        done,
      },
      result,
      stream,
    )
  }

  // Both writers wait on the same exhausted connection credit. The higher
  // priority writer was queued second; it must consume new credit first.
  #[tokio::test]
  async fn priority_wins_after_connection_flow_control_unblocks() {
    timeout(Duration::from_secs(5), async {
      let (sender, receiver) = pair(4096, 65536).await;
      let mut filler = sender.open_uni().await.unwrap();
      filler.write_all(&[1; 4096]).await.unwrap();
      filler.finish().unwrap();
      let mut filler_rx = receiver.accept_uni().await.unwrap();
      let (low, low_done, low_stream) =
        request(sender.open_uni().await.unwrap(), 2, 32768, -100).await;
      let (high, high_done, high_stream) =
        request(sender.open_uni().await.unwrap(), 3, 32768, 100).await;
      let (tx, rx) = mpsc::unbounded_channel();
      tx.send(low).unwrap();
      tx.send(high).unwrap();
      let worker = tokio::spawn(run(rx));
      // Only now release the exhausted shared receive window.
      assert_eq!(filler_rx.read_to_end(4096).await.unwrap(), vec![1; 4096]);
      let reader = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..2 {
          let mut stream = receiver.accept_uni().await.unwrap();
          tasks.push(tokio::spawn(async move {
            stream.read_to_end(32768).await.unwrap()
          }));
        }
        let mut values = Vec::new();
        for task in tasks {
          values.push(task.await.unwrap());
        }
        values
      });
      tokio::pin!(low_done);
      tokio::pin!(high_done);
      tokio::select! {
        biased;
        result = &mut high_done => result.unwrap().unwrap(),
        _ = &mut low_done => panic!("lower priority admitted before higher priority"),
      }
      high_stream.lock().await.finish().await.unwrap();
      low_done.await.unwrap().unwrap();
      low_stream.lock().await.finish().await.unwrap();
      let values = reader.await.unwrap();
      assert!(values.contains(&vec![2; 32768]));
      assert!(values.contains(&vec![3; 32768]));
      drop(tx);
      worker.await.unwrap();
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn blocked_high_priority_stream_does_not_block_other_streams() {
    timeout(Duration::from_secs(5), async {
      let (sender, receiver) = pair(65536, 4096).await;
      let mut high = sender.open_uni().await.unwrap();
      high.write_all(&[3; 4096]).await.unwrap();
      let mut high_rx = receiver.accept_uni().await.unwrap();
      let (high, high_done, high_stream) = request(high, 4, 4096, 100).await;
      let (low, low_done, low_stream) =
        request(sender.open_uni().await.unwrap(), 2, 4096, -100).await;
      let (tx, rx) = mpsc::unbounded_channel();
      tx.send(high).unwrap();
      tx.send(low).unwrap();
      let worker = tokio::spawn(run(rx));
      low_done.await.unwrap().unwrap();
      low_stream.lock().await.finish().await.unwrap();
      let mut low_rx = receiver.accept_uni().await.unwrap();
      assert_eq!(low_rx.read_to_end(4096).await.unwrap(), vec![2; 4096]);
      let mut first = [0; 4096];
      high_rx.read_exact(&mut first).await.unwrap();
      assert_eq!(first, [3; 4096]);
      high_done.await.unwrap().unwrap();
      high_stream.lock().await.finish().await.unwrap();
      assert_eq!(high_rx.read_to_end(4096).await.unwrap(), vec![4; 4096]);
      drop(tx);
      worker.await.unwrap();
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn cancelled_write_releases_stream_even_without_new_credit() {
    timeout(Duration::from_secs(5), async {
      let (sender, receiver) = pair(4096, 4096).await;
      let stream = Arc::new(Mutex::new(TransportSendStream::Quic(
        sender.open_uni().await.unwrap(),
      )));
      let writer = PriorityWriter::default();
      let retained = stream.clone();
      let task_writer = writer.clone();
      let task = tokio::spawn(async move {
        task_writer
          .write_all(stream, Bytes::from(vec![9; 65536]))
          .await
      });
      let mut received = receiver.accept_uni().await.unwrap();
      task.abort();
      let _ = task.await;
      // Cancellation wakes the scheduler even when the transport remains blocked.
      let mut guard = retained.lock().await;
      assert!(guard.write_all(b"later object").await.is_err());
      assert!(received.read_to_end(65536).await.is_err());
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn stopped_stream_reports_error_to_caller() {
    timeout(Duration::from_secs(5), async {
      let (sender, receiver) = pair(4096, 4096).await;
      let stream = Arc::new(Mutex::new(TransportSendStream::Quic(
        sender.open_uni().await.unwrap(),
      )));
      let writer = PriorityWriter::default();
      let task =
        tokio::spawn(async move { writer.write_all(stream, Bytes::from(vec![9; 65536])).await });
      let mut received = receiver.accept_uni().await.unwrap();
      received.stop(77u32.into()).unwrap();
      assert!(matches!(
        task.await.unwrap(),
        Err(TransportWriteError::ClosedOrStopped)
      ));
    })
    .await
    .unwrap();
  }
  #[tokio::test]
  async fn reserved_header_precedes_concurrent_object() {
    timeout(Duration::from_secs(5), async {
      let (sender, receiver) = pair(4096, 4096).await;
      let stream = Arc::new(Mutex::new(TransportSendStream::Quic(
        sender.open_uni().await.unwrap(),
      )));
      let header_guard = stream.clone().lock_owned().await;
      let writer = PriorityWriter::default();
      let object_writer = writer.clone();
      let object_stream = stream.clone();
      let (started, ready) = oneshot::channel();
      let object = tokio::spawn(async move {
        started.send(()).unwrap();
        object_writer
          .write_all(object_stream, Bytes::from_static(b"object"))
          .await
          .unwrap();
      });
      ready.await.unwrap();
      tokio::task::yield_now().await;
      writer
        .write_all_locked(header_guard, Bytes::from_static(b"header"))
        .await
        .unwrap();
      object.await.unwrap();
      stream.lock().await.finish().await.unwrap();
      let mut received = receiver.accept_uni().await.unwrap();
      assert_eq!(received.read_to_end(12).await.unwrap(), b"headerobject");
    })
    .await
    .unwrap();
  }
}
