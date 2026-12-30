use super::*;

#[test]
fn unavailable_classification_uses_the_io_error_kind() {
    let missing = io::Error::new(io::ErrorKind::NotFound, "missing socket");
    let error = NetdConnectionError::new(Path::new("/run/corsax-netd/netd.sock"), &missing);
    assert!(error.is_unavailable());
    assert!(error.detail().contains(NETD_UNAVAILABLE_ERROR));

    let permission = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
    let error = NetdConnectionError::new(Path::new("/run/corsax-netd/netd.sock"), &permission);
    assert!(!error.is_unavailable());
    assert!(!error.detail().contains(NETD_UNAVAILABLE_ERROR));
}

#[test]
fn connection_error_preserves_the_structured_kind() {
    let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
    let error = ConnectionError::netd_connect(Path::new("/tmp/netd.sock"), refused);
    let structured = error.netd_connection.expect("structured netd error");
    assert_eq!(structured.kind, io::ErrorKind::ConnectionRefused);
    assert!(structured.is_unavailable());
    assert_eq!(error.detail, structured.detail());
}
