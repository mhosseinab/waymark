//! Read-only platform utilities, bounded in both time and output size.
use std::{
    io::{self, Read},
    os::unix::process::CommandExt,
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

struct Running(Child, bool);
impl Running {
    fn stop(&mut self) {
        // Every utility starts in its own process group. Kill only that group,
        // including a child which inherited a pipe and would prevent EOF.
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGKILL);
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        if self.1 {
            self.stop();
        }
    }
}

fn read_limited(mut stream: impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    stream
        .by_ref()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buffer)?;
    if buffer.len() > max_bytes {
        Err(io::Error::other(
            "Platform utility exceeded its output limit",
        ))
    } else {
        Ok(buffer)
    }
}

pub(crate) fn output(
    command: &mut Command,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.process_group(0);
    let mut process = Running(command.spawn()?, true);
    let stdout = process.0.stdout.take().expect("piped stdout");
    let stderr = process.0.stderr.take().expect("piped stderr");
    let (sender, receiver) = mpsc::channel();
    let other = sender.clone();
    thread::spawn(move || {
        let _ = sender.send((true, read_limited(stdout, max_bytes)));
    });
    thread::spawn(move || {
        let _ = other.send((false, read_limited(stderr, max_bytes)));
    });
    let deadline = Instant::now() + timeout;
    let mut streams = [None, None];
    let mut status = None;
    loop {
        while let Ok((is_stdout, result)) = receiver.try_recv() {
            streams[usize::from(!is_stdout)] = Some(result?);
        }
        if status.is_none() {
            status = process.0.try_wait()?;
        }
        if let Some(status) = status
            && streams.iter().all(Option::is_some)
        {
            // The child was reaped and both pipes reached EOF. Do not signal
            // its old process group after a successful completion.
            process.1 = false;
            return Ok(Output {
                status,
                stdout: streams[0].take().unwrap(),
                stderr: streams[1].take().unwrap(),
            });
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Platform utility timed out",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_output_and_failure_status() {
        let output = output(
            Command::new("/bin/sh").args(["-c", "printf sample; printf failure >&2; exit 7"]),
            Duration::from_secs(2),
            1024,
        )
        .unwrap();
        assert_eq!(output.stdout, b"sample");
        assert_eq!(output.stderr, b"failure");
        assert_eq!(output.status.code(), Some(7));
    }

    #[test]
    fn stops_a_hanging_child_and_inherited_pipes() {
        let start = Instant::now();
        let error = output(
            Command::new("/bin/sh").args(["-c", "sleep 30 & wait"]),
            Duration::from_millis(100),
            1024,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn refuses_unbounded_output() {
        let error = output(
            Command::new("/bin/sh").args(["-c", "while :; do printf 1234567890; done"]),
            Duration::from_secs(2),
            64,
        )
        .unwrap_err();
        assert!(error.to_string().contains("output limit"));
    }
}
