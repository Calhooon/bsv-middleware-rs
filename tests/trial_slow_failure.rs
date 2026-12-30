#[test]
fn a_slow_failure_is_a_failure() {
    std::thread::sleep(std::time::Duration::from_secs(5));
    panic!("a trial: this test fails");
}
