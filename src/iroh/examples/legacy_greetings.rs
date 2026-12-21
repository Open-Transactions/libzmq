// SPDX-License-Identifier: MPL-2.0
//! Local CTest peer for exercising greeting rejection before ZAP.
use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let id = args.next().unwrap().parse().unwrap();
    let port: u16 = args.next().unwrap().parse().unwrap();
    let target = EndpointAddr::new(id).with_ip_addr(([127, 0, 0, 1], port).into());
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    for major in [1, 3] {
        // ZMTP 2.0 uses revision byte 1. ZMTP 3.0 uses revision 3, minor 0.
        let mut greeting = [0u8; 64];
        greeting[0] = 0xff;
        greeting[8] = 1;
        greeting[9] = 0x7f;
        greeting[10] = major;
        greeting[12..16].copy_from_slice(b"NULL");
        let conn = ep.connect(target.clone(), b"zmtp/3/legacy").await.unwrap();
        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        let size = if major == 1 { 12 } else { 64 };
        tx.write_all(&greeting[..size]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .unwrap();
    }
    ep.close().await;
}
