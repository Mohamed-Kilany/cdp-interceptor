//! Standalone simulated TV for demos: `cdp-simulator [--port 9333] [--flavour webos|tizen] [--legacy]`
//! Then point CDPInterceptor at http://127.0.0.1:<port> and POST /simulator/run
//! (or use the GUI's simulator demo) to make the app call its backend.

use cdp_interceptor_simulator::{Simulator, SimulatorConfig};

#[tokio::main]
async fn main() {
    let mut port = 9333u16;
    let mut flavour = "webos".to_owned();
    let mut legacy = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = args.next().and_then(|v| v.parse().ok()).unwrap_or(port),
            "--flavour" => flavour = args.next().unwrap_or(flavour),
            "--legacy" => legacy = true,
            other => eprintln!("ignoring unknown argument: {other}"),
        }
    }
    let sim = Simulator::start_on(
        port,
        SimulatorConfig {
            flavour,
            legacy_only: legacy,
            ..Default::default()
        },
    )
    .await
    .expect("bind simulator");
    println!(
        "Simulated {} TV listening on http://127.0.0.1:{}",
        sim.flavour(),
        sim.port
    );
    println!("Discovery: {}", sim.discovery_url());
    println!(
        "Trigger app traffic: POST http://127.0.0.1:{}/simulator/run",
        sim.port
    );
    tokio::signal::ctrl_c().await.ok();
}
