use std::time::Duration;

use serde_json::json;
use tuya_rs::connection::{
    build_dps_json, now, DeviceConfig, Transport, TuyaCommand, TuyaConnection,
};

fn main() {
    let dev_id = std::env::var("DEV_ID").expect("DEV_ID");
    let ip = std::env::var("DEV_IP").expect("DEV_IP");
    let key = std::env::var("DEV_KEY").expect("DEV_KEY");
    let version: f32 = std::env::var("DEV_VER")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3.3);
    let action = std::env::var("ACTION").unwrap_or_else(|_| "query".into());

    let config = DeviceConfig {
        dev_id: dev_id.clone(),
        address: ip.clone(),
        local_key: key,
        version,
        ..Default::default()
    };

    println!("connecting to {dev_id} @ {ip} (v{version}) ...");
    let mut conn = TuyaConnection::connect(&config).expect("connect failed");
    println!("connected!");

    match action.as_str() {
        "query" => {
            let resp = conn
                .send(TuyaCommand::DpQuery, b"{}".to_vec())
                .expect("dpquery failed");
            println!("ACK: {:?}", String::from_utf8_lossy(&resp.payload));
            std::thread::sleep(Duration::from_millis(300));
            match conn.recv() {
                Ok(p) => println!("STATUS: {:?}", String::from_utf8_lossy(&p.payload)),
                Err(e) => println!("(no extra status packet: {e})"),
            }
        }
        "on" | "off" => {
            let on = action == "on";
            let (cmd, payload) = if version >= 3.4 {
                (
                    TuyaCommand::ControlNew,
                    serde_json::json!({"protocol": 5, "t": now(), "data": {"dps": {"20": on}}}).to_string(),
                )
            } else {
                (
                    TuyaCommand::Control,
                    build_dps_json(&dev_id, now(), &[("20", json!(on))]),
                )
            };
            let resp = conn
                .send(cmd, payload.into_bytes())
                .expect("control failed");
            println!("switch -> {on}: {:?}", String::from_utf8_lossy(&resp.payload));
        }
        "colour" => {
            let (cmd, payload) = if version >= 3.4 {
                (
                    TuyaCommand::ControlNew,
                    serde_json::json!({"protocol": 5, "t": now(), "data": {"dps": {"21": "colour", "24": {"h": 0, "s": 1000, "v": 1000}}}}).to_string(),
                )
            } else {
                (
                    TuyaCommand::Control,
                    build_dps_json(
                        &dev_id,
                        now(),
                        &[
                            ("21", json!("colour")),
                            ("24", json!({"h": 0, "s": 1000, "v": 1000})),
                        ],
                    ),
                )
            };
            let resp = conn
                .send(cmd, payload.into_bytes())
                .expect("control failed");
            println!("colour red: {:?}", String::from_utf8_lossy(&resp.payload));
        }
        "bright" => {
            let pct: i64 = std::env::var("PCT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(500);
            let (cmd, payload) = if version >= 3.4 {
                (
                    TuyaCommand::ControlNew,
                    serde_json::json!({"protocol": 5, "t": now(), "data": {"dps": {"22": pct}}}).to_string(),
                )
            } else {
                (
                    TuyaCommand::Control,
                    build_dps_json(&dev_id, now(), &[("22", json!(pct))]),
                )
            };
            let resp = conn
                .send(cmd, payload.into_bytes())
                .expect("control failed");
            println!("brightness {pct}: {:?}", String::from_utf8_lossy(&resp.payload));
        }
        "white" => {
            let bright: i64 = std::env::var("PCT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000);
            let (cmd, payload) = if version >= 3.4 {
                (
                    TuyaCommand::ControlNew,
                    serde_json::json!({"protocol": 5, "t": now(), "data": {"dps": {"20": true, "21": "white", "22": bright}}}).to_string(),
                )
            } else {
                (
                    TuyaCommand::Control,
                    build_dps_json(
                        &dev_id,
                        now(),
                        &[("20", json!(true)), ("21", json!("white")), ("22", json!(bright))],
                    ),
                )
            };
            let resp = conn
                .send(cmd, payload.into_bytes())
                .expect("control failed");
            println!("white on ({bright}): {:?}", String::from_utf8_lossy(&resp.payload));
        }
        other => panic!("unknown ACTION {other}"),
    }
}
