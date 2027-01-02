use super::*;
use std::net::Shutdown;

// Exercise the real listener/handshake/decoder without starting the worker,
// observer, background sync, or any privileged process operation.
fn rejected_request(payload: &[u8], valid_auth: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let secret = [42; 32];
    let worker = std::thread::spawn(move || {
        let store = LocalStoreState::new(None);
        let server = initialize_server_state_at(None, Arc::clone(&store.store));
        let observer = ForegroundObserverState::new();
        serve(
            listener.accept().unwrap().0,
            &secret,
            &server,
            &store,
            &observer,
        )
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.write_all(&[1; 32]).unwrap();
    let mut server_proof = [0; 32];
    let mut challenge = [0; 32];
    client.read_exact(&mut server_proof).unwrap();
    client.read_exact(&mut challenge).unwrap();
    assert!(verify(&secret, &[1; 32], b"server", &server_proof).is_ok());
    let client_secret = if valid_auth { secret } else { [43; 32] };
    client
        .write_all(proof(&client_secret, &challenge, b"client").as_ref())
        .unwrap();
    if valid_auth {
        client.write_all(payload).unwrap();
    }
    let _ = client.shutdown(Shutdown::Write);
    assert_eq!(worker.join().unwrap(), Err(UNAVAILABLE));
    let mut response = [0; 1];
    assert!(matches!(client.read(&mut response), Ok(0) | Err(_)));
}

#[test]
fn rejects_oversized_malformed_and_truncated_frames_after_authentication() {
    rejected_request(&((MAX_FRAME as u32) + 1).to_be_bytes(), true);
    rejected_request(&[0, 0, 0, 1, b'{'], true);
    rejected_request(&[0, 0, 0, 10, b'{'], true);
}

#[test]
fn rejects_invalid_client_proof_on_loopback() {
    rejected_request(&[], false);
}
