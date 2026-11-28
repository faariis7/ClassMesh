use std::io;
use std::time::Duration;

pub(crate) async fn wait_for_sender_retirement(
    timeout: Duration,
    is_finished: impl Fn() -> bool,
) -> io::Result<()> {
    tokio::time::timeout(timeout, async {
        while !is_finished() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::Interrupted,
            "Local presentation sender did not retire in time",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn disconnect_refuses_replacement_until_the_sender_retires() {
        let deadline = Duration::from_secs(10);
        let start = tokio::time::Instant::now();
        let ready_at = start + Duration::from_millis(60);
        wait_for_sender_retirement(deadline, || tokio::time::Instant::now() >= ready_at)
            .await
            .unwrap();
        assert!(tokio::time::Instant::now() >= ready_at);

        let start = tokio::time::Instant::now();
        let failure = wait_for_sender_retirement(deadline, || false)
            .await
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::Interrupted);
        assert_eq!(tokio::time::Instant::now() - start, deadline);
    }
}
