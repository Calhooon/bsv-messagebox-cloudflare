#[test]
fn trial_slow_failure() {
    std::thread::sleep(std::time::Duration::from_secs(5));
    panic!("the trial fails");
}
