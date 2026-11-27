//! Live Named Pipe / Unix Socket integration test for `InMemorySshAgent`.

use ed25519_dalek::ed25519::signature::Verifier;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use vault_core::{
    generate_ed25519_ssh_key,
    model::dev::SshKeyCredential,
    ssh_agent::{
        SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SSH_AGENT_FAILURE,
        SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
    },
    DevSecretData, InMemorySshAgent, ItemData, VaultDocument, VaultItem,
};

#[test]
fn test_live_ssh_agent_pipe_socket_full_lifecycle() {
    let mut doc = VaultDocument::new();
    let keypair = generate_ed25519_ssh_key("live-pipe-tester@arca.dev");

    let mut dev = DevSecretData::default();
    dev.ssh_keys.push(SshKeyCredential {
        key_type: "ed25519".to_string(),
        private_key: keypair.private_key,
        public_key: keypair.public_key,
        passphrase: None,
        fingerprint: keypair.fingerprint.clone(),
        ssh_agent_enabled: true,
    });
    doc.add_item(VaultItem::new("SSH Key", ItemData::DevSecret(dev)));

    let agent = Arc::new(Mutex::new(InMemorySshAgent::new()));
    let (pub_wire_expected, verifying_key_expected, expected_comment) = {
        let mut g = agent.lock().expect("agent mutex poisoned");
        g.load_from_document(&doc);
        assert!(g.is_unlocked());
        assert_eq!(g.key_count(), 1);
        let resp = g
            .handle_message(&[SSH_AGENTC_REQUEST_IDENTITIES])
            .expect("identities");
        let blob_len = u32::from_be_bytes([resp[9], resp[10], resp[11], resp[12]]) as usize;
        let pub_wire = resp[13..13 + blob_len].to_vec();
        let comment_len_off = 13 + blob_len;
        let comment_len = u32::from_be_bytes([
            resp[comment_len_off],
            resp[comment_len_off + 1],
            resp[comment_len_off + 2],
            resp[comment_len_off + 3],
        ]) as usize;
        let comment = String::from_utf8(
            resp[comment_len_off + 4..comment_len_off + 4 + comment_len].to_vec(),
        )
        .expect("utf8 comment");
        let vk_bytes: [u8; 32] = pub_wire[pub_wire.len() - 32..]
            .try_into()
            .expect("32-byte ed25519 pubkey");
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&vk_bytes).expect("valid verifying key");
        (pub_wire, vk, comment)
    };

    #[cfg(windows)]
    let pipe_name = format!(r"\\.\pipe\arca-test-pipe-{}", uuid::Uuid::new_v4());
    #[cfg(not(windows))]
    let temp_dir = tempfile::tempdir().expect("tempdir");
    #[cfg(not(windows))]
    let sock_path = temp_dir.path().join("test-ssh.sock");

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

    let server_agent = Arc::clone(&agent);
    #[cfg(windows)]
    let server_pipe_name = pipe_name.clone();
    #[cfg(not(windows))]
    let server_sock_path = sock_path.clone();

    let server_handle = std::thread::spawn(move || {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use std::os::windows::io::{FromRawHandle, IntoRawHandle};
            use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
            use windows_sys::Win32::System::Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
                PIPE_TYPE_BYTE, PIPE_WAIT,
            };

            let wide_name: Vec<u16> = std::ffi::OsStr::new(&server_pipe_name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            loop {
                // SAFETY: `wide_name` is null-terminated UTF-16 and outlives `CreateNamedPipeW`.
                let handle = unsafe {
                    CreateNamedPipeW(
                        wide_name.as_ptr(),
                        PIPE_ACCESS_DUPLEX,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                        2,
                        65536,
                        65536,
                        0,
                        std::ptr::null_mut(),
                    )
                };
                if handle == INVALID_HANDLE_VALUE {
                    break;
                }
                let _ = ready_tx.send(());

                // SAFETY: `handle` is a valid named pipe handle returned by `CreateNamedPipeW`.
                let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
                if stop_rx.try_recv().is_ok() {
                    // SAFETY: `handle` is valid and not yet wrapped in `File`.
                    unsafe {
                        CloseHandle(handle);
                    }
                    break;
                }

                // SAFETY: `GetLastError` reads the calling thread's error code.
                let last_err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                if connected != 0 || last_err == 535 {
                    // SAFETY: `handle` is an open, connected pipe handle owned exclusively here.
                    let mut file = unsafe { std::fs::File::from_raw_handle(handle as _) };
                    {
                        let agent_ref = server_agent.lock().expect("agent mutex");
                        let _ = agent_ref.process_stream(&mut file);
                    }
                    let raw = file.into_raw_handle();
                    // SAFETY: `raw` is the valid pipe handle extracted from `file`.
                    unsafe {
                        DisconnectNamedPipe(raw as _);
                        CloseHandle(raw as _);
                    }
                } else {
                    // SAFETY: `handle` is valid and failed to connect.
                    unsafe {
                        CloseHandle(handle);
                    }
                }

                if stop_rx.try_recv().is_ok() {
                    break;
                }
            }
        }

        #[cfg(not(windows))]
        {
            use std::os::unix::net::UnixListener;
            let listener = UnixListener::bind(&server_sock_path).expect("bind unix socket");
            listener
                .set_nonblocking(true)
                .expect("set_nonblocking unix listener");
            let _ = ready_tx.send(());
            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(5)));
                        let agent_ref = server_agent.lock().expect("agent mutex");
                        let _ = agent_ref.process_stream(&mut s);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        }
    });

    ready_rx.recv().expect("server ready");

    #[cfg(windows)]
    let mut client_stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&pipe_name)
        .expect("open named pipe");
    #[cfg(not(windows))]
    let mut client_stream = {
        let s = std::os::unix::net::UnixStream::connect(&sock_path).expect("connect");
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(5)));
        s
    };

    let mut req_identities = Vec::new();
    req_identities.extend_from_slice(&1u32.to_be_bytes());
    req_identities.push(SSH_AGENTC_REQUEST_IDENTITIES);
    client_stream.write_all(&req_identities).expect("write");
    client_stream.flush().expect("flush");

    let mut len_buf = [0u8; 4];
    client_stream.read_exact(&mut len_buf).expect("read len");
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    client_stream.read_exact(&mut resp).expect("read resp");

    assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
    let key_count = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]);
    assert_eq!(key_count, 1);

    let blob_len = u32::from_be_bytes([resp[5], resp[6], resp[7], resp[8]]) as usize;
    let blob = &resp[9..9 + blob_len];
    assert_eq!(blob, pub_wire_expected.as_slice());

    let comment_len_offset = 9 + blob_len;
    let comment_len = u32::from_be_bytes([
        resp[comment_len_offset],
        resp[comment_len_offset + 1],
        resp[comment_len_offset + 2],
        resp[comment_len_offset + 3],
    ]) as usize;
    let comment_offset = comment_len_offset + 4;
    let comment =
        std::str::from_utf8(&resp[comment_offset..comment_offset + comment_len]).expect("utf8");
    assert_eq!(comment, expected_comment);

    let challenge = b"live-pipe-openssh-challenge-987654";
    let mut sign_req = Vec::new();
    sign_req.push(SSH_AGENTC_SIGN_REQUEST);
    sign_req.extend_from_slice(&(pub_wire_expected.len() as u32).to_be_bytes());
    sign_req.extend_from_slice(&pub_wire_expected);
    sign_req.extend_from_slice(&(challenge.len() as u32).to_be_bytes());
    sign_req.extend_from_slice(challenge);
    sign_req.extend_from_slice(&0u32.to_be_bytes());

    let mut framed_sign_req = Vec::new();
    framed_sign_req.extend_from_slice(&(sign_req.len() as u32).to_be_bytes());
    framed_sign_req.extend_from_slice(&sign_req);
    client_stream.write_all(&framed_sign_req).expect("write");
    client_stream.flush().expect("flush");

    client_stream.read_exact(&mut len_buf).expect("read len");
    let sign_resp_len = u32::from_be_bytes(len_buf) as usize;
    let mut sign_resp = vec![0u8; sign_resp_len];
    client_stream.read_exact(&mut sign_resp).expect("read resp");

    assert_eq!(sign_resp[0], SSH_AGENT_SIGN_RESPONSE);
    let sig_blob_offset = 5;
    let type_len = u32::from_be_bytes([
        sign_resp[sig_blob_offset],
        sign_resp[sig_blob_offset + 1],
        sign_resp[sig_blob_offset + 2],
        sign_resp[sig_blob_offset + 3],
    ]) as usize;
    let sig_len_offset = sig_blob_offset + 4 + type_len;
    let sig_len = u32::from_be_bytes([
        sign_resp[sig_len_offset],
        sign_resp[sig_len_offset + 1],
        sign_resp[sig_len_offset + 2],
        sign_resp[sig_len_offset + 3],
    ]) as usize;
    assert_eq!(sig_len, 64);

    let sig_offset = sig_len_offset + 4;
    let signature_bytes = &sign_resp[sig_offset..sig_offset + 64];
    let signature = ed25519_dalek::Signature::from_slice(signature_bytes).expect("sig");
    verifying_key_expected
        .verify(challenge, &signature)
        .expect("Ed25519 signature verified");

    drop(client_stream);

    {
        let mut g = agent.lock().expect("agent mutex");
        g.lock();
        assert!(!g.is_unlocked());
        assert_eq!(g.key_count(), 0);
    }

    #[cfg(windows)]
    let _ = ready_rx.recv();

    #[cfg(windows)]
    let mut locked_client_stream = {
        let start = std::time::Instant::now();
        loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe_name)
            {
                Ok(f) => break f,
                Err(_) if start.elapsed() < std::time::Duration::from_secs(2) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("Failed to open locked named pipe: {e}"),
            }
        }
    };
    #[cfg(not(windows))]
    let mut locked_client_stream = {
        let s = std::os::unix::net::UnixStream::connect(&sock_path).expect("connect locked");
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(5)));
        s
    };

    locked_client_stream
        .write_all(&req_identities)
        .expect("write");
    locked_client_stream.flush().expect("flush");
    locked_client_stream.read_exact(&mut len_buf).expect("len");
    let locked_len = u32::from_be_bytes(len_buf) as usize;
    let mut locked_resp = vec![0u8; locked_len];
    locked_client_stream
        .read_exact(&mut locked_resp)
        .expect("resp");

    assert_eq!(locked_resp[0], SSH_AGENT_IDENTITIES_ANSWER);
    let locked_key_count = u32::from_be_bytes([
        locked_resp[1],
        locked_resp[2],
        locked_resp[3],
        locked_resp[4],
    ]);
    assert_eq!(locked_key_count, 0);

    locked_client_stream
        .write_all(&framed_sign_req)
        .expect("write");
    locked_client_stream.flush().expect("flush");
    locked_client_stream.read_exact(&mut len_buf).expect("len");
    let fail_len = u32::from_be_bytes(len_buf) as usize;
    let mut fail_resp = vec![0u8; fail_len];
    locked_client_stream
        .read_exact(&mut fail_resp)
        .expect("resp");
    assert_eq!(fail_resp[0], SSH_AGENT_FAILURE);

    drop(locked_client_stream);

    let _ = stop_tx.send(());
    #[cfg(windows)]
    {
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe_name);
    }
    #[cfg(not(windows))]
    {
        let _ = std::os::unix::net::UnixStream::connect(&sock_path);
    }

    let _ = server_handle.join();
}
