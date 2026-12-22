//! Email breach lookup (XposedOrNot, free) and password leak check (Have I Been Pwned; the password stays here).
use crate::util::*;
use crate::{net, settings};
use anyhow::Result;
use regex_lite::Regex;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::collections::BTreeSet;
use std::time::Duration;

fn get(url: &str) -> Result<(u16, String), String> {
    let r = net::get(url, "*/*", Duration::from_secs(20))?;
    Ok((r.status, r.text()?))
}

pub fn check_email(email: &str) -> Result<Value> {
    let email = email.trim();
    if !Regex::new(r"^[^@\s]+@[^@\s]+\.[^@\s]+$").unwrap().is_match(email) {
        return Ok(fail("That doesn't look like an email address."));
    }
    let q: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
    let (code, body) = match get(&format!("https://api.xposedornot.com/v1/breach-analytics?email={q}")) {
        Ok(r) => r,
        Err(e) => return Ok(fail(format!("Couldn't reach the breach database: {e}"))),
    };
    let data: Value = match code {
        // a reply we can't read must not turn into "not found in any breach"
        200 => match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => return Ok(fail("The breach database sent an answer PC Shield couldn't read. Try again in a minute.")),
        },
        404 => Value::Null,
        _ => return Ok(fail(format!("Breach database returned an error ({code}). Try again in a minute."))),
    };
    let mut breaches: Vec<Value> = data["ExposedBreaches"]["breaches_details"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| {
            json!({"name": b["breach"], "domain": b["domain"], "date": b["xposed_date"], "records": b["xposed_records"],
                "data": s(b, "xposed_data"), "password_risk": b["password_risk"], "industry": b["industry"],
                "details": s(b, "details"), "logo": b["logo"]})
        })
        .collect();
    let date = |b: &Value| match &b["date"] {
        Value::String(d) => d.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    breaches.sort_by_key(|b| std::cmp::Reverse(date(b)));
    let exposed: BTreeSet<&str> =
        breaches.iter().flat_map(|b| s(b, "data").split(';')).map(str::trim).filter(|t| !t.is_empty()).collect();
    let risk = &data["BreachMetrics"]["risk"][0];
    let (checked, count) = (now_iso(), breaches.len());
    settings::save("footprint", json!({"email": email, "checked": checked, "count": count, "risk_label": risk["risk_label"]}))?;
    Ok(json!({"ok": true, "email": email, "checked": checked, "count": count, "breaches": breaches,
        "exposed_types": exposed, "risk_label": risk["risk_label"], "risk_score": risk["risk_score"]}))
}

pub fn check_password(password: &str) -> Value {
    if password.is_empty() {
        return fail("Enter a password.");
    }
    let hash = base16ct::upper::encode_string(&Sha1::digest(password.as_bytes()));
    let (head, tail) = hash.split_at(5);
    match get(&format!("https://api.pwnedpasswords.com/range/{head}")) {
        Err(e) => fail(format!("Couldn't reach the password database: {e}")),
        Ok((200, body)) => {
            let hit = body.lines().filter_map(|l| l.split_once(':')).find(|(t, _)| t.trim().eq_ignore_ascii_case(tail));
            json!({"ok": true, "count": hit.and_then(|(_, n)| n.trim().parse::<u64>().ok()).unwrap_or(0)})
        }
        Ok((code, _)) => fail(format!("Password database error ({code}).")),
    }
}
