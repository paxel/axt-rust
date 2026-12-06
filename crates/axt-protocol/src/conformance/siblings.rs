//! `siblings` (`spec/conformance.md`, section 5.14): a session of one device of a set with
//! its siblings, step by step.

use std::collections::BTreeMap;

use serde_json::{Map, Value as Json, json};

use super::{
    Failure, bytes, flag, hex, integer, keep_of, key, object, required_version, sized, string,
    sync_state, sync_state_json, text_of, version_text,
};
use crate::device_sets::Key;
use crate::keys::SigningSeed;
use crate::node::Store;
use crate::siblings::{
    Device, DeviceInput, Full, Held, KeptInput, KnownInput, LayerAction, LayerInput, OnDelete,
    RecordInput, RecordView, Taken,
};
use crate::sync::Action;
use crate::type_description::TypeDescription;

/// The list `name` of the input; empty when it is missing.
fn list<'a>(input: &'a Map<String, Json>, name: &str) -> &'a [Json] {
    input
        .get(name)
        .and_then(Json::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The keys of the list `name` of the input.
fn key_list(input: &Map<String, Json>, name: &str) -> Result<Vec<Key>, Failure> {
    list(input, name).iter().map(key).collect()
}

/// The strings of the list `name` of the input.
fn text_list(input: &Map<String, Json>, name: &str) -> Vec<String> {
    list(input, name)
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_owned)
        .collect()
}

/// A key given as the name of a member.
fn key_of_name(name: &str) -> Result<Key, Failure> {
    key(&Json::String(name.to_owned()))
}

/// A whole number given as a number or as a string.
fn number(value: &Json) -> Result<i64, Failure> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|t| t.parse().ok()))
        .ok_or_else(|| Failure::BadRequest("no whole number".into()))
}

/// What a set does with a `DELETE` or a `WITHDRAW` of another app.
fn on_delete(value: Option<&Json>, default: OnDelete) -> Result<OnDelete, Failure> {
    match value.and_then(Json::as_str) {
        None => Ok(default),
        Some("delete") => Ok(OnDelete::Delete),
        Some("keep") => Ok(OnDelete::Keep),
        Some(other) => Err(Failure::BadRequest(format!("no choice {other}"))),
    }
}

/// A state of the input with the keep of an owner's layer.
fn full_of(value: Option<&Json>) -> Result<Full, Failure> {
    Ok(Full {
        state: sync_state(value)?.ok_or_else(|| Failure::BadRequest("no state".into()))?,
        keep: keep_of(value)?,
    })
}

/// A record of the set as the input gives it.
fn record_input(v: &Json) -> Result<RecordInput, Failure> {
    let v = v
        .as_object()
        .ok_or_else(|| Failure::BadRequest("a record is no object".into()))?;
    let held = Held {
        type_name: string(v, "type")?.to_owned(),
        full: Full {
            state: sync_state(v.get("state"))?
                .ok_or_else(|| Failure::BadRequest("no state".into()))?,
            keep: None,
        },
        sibling_stamp: version_text(v, "sibling_stamp")?,
        to_pass: version_text(v, "to_pass")?,
        incomplete: flag(v, "incomplete"),
        ..Held::default()
    };
    let mut siblings = Vec::new();
    if let Some(Json::Object(of)) = v.get("siblings") {
        for (sibling, s) in of {
            let s = s
                .as_object()
                .ok_or_else(|| Failure::BadRequest("a sibling is no object".into()))?;
            siblings.push((
                key_of_name(sibling)?,
                flag(s, "known"),
                text_list(s, "delivered"),
                flag(s, "removal"),
            ));
        }
    }
    Ok(RecordInput {
        id: string(v, "id")?.to_owned(),
        held,
        siblings,
    })
}

/// A kept message of a known sender as the input gives it.
fn kept_input(v: &Json) -> Result<KeptInput, Failure> {
    let v = v
        .as_object()
        .ok_or_else(|| Failure::BadRequest("a kept message is no object".into()))?;
    Ok(KeptInput {
        message: bytes(v.get("message"))?,
        delivered: key_list(v, "delivered")?,
        schema: v.get("schema").and_then(Json::as_str).map(str::to_owned),
        type_name: v.get("type").and_then(Json::as_str).map(str::to_owned),
    })
}

/// A known sender as the input gives it.
fn known_input(v: &Json) -> Result<KnownInput, Failure> {
    let v = v
        .as_object()
        .ok_or_else(|| Failure::BadRequest("a sender is no object".into()))?;
    let kept = |name: &str| {
        list(v, name)
            .iter()
            .map(kept_input)
            .collect::<Result<Vec<_>, _>>()
    };
    let known_by = match v.get("known_by") {
        None => None,
        Some(Json::String(user)) if user == "user" => None,
        Some(_) => Some(key_list(v, "known_by")?),
    };
    let mut layers = Vec::new();
    for item in list(v, "layers") {
        let item = item
            .as_object()
            .ok_or_else(|| Failure::BadRequest("a layer is no object".into()))?;
        let mut siblings = Vec::new();
        if let Some(Json::Object(of)) = item.get("siblings") {
            for (sibling, s) in of {
                let s = s
                    .as_object()
                    .ok_or_else(|| Failure::BadRequest("a sibling is no object".into()))?;
                siblings.push((
                    key_of_name(sibling)?,
                    flag(s, "known"),
                    text_list(s, "delivered"),
                    flag(s, "removal"),
                    flag(s, "keep"),
                ));
            }
        }
        layers.push(LayerInput {
            id: string(item, "id")?.to_owned(),
            type_name: string(item, "type")?.to_owned(),
            full: full_of(item.get("state"))?,
            siblings,
        });
    }
    Ok(KnownInput {
        origin: key(v.get("origin").unwrap_or(&Json::Null))?,
        known_by,
        current: key_list(v, "current")?,
        removed: key_list(v, "removed")?,
        chain: kept("chain")?,
        manifests: kept("manifests")?,
        records: kept("records")?,
        proposals: kept("proposals")?,
        layers,
    })
}

/// The device of a session, from the `device` of its input.
fn device_of(v: &Map<String, Json>) -> Result<Device, Failure> {
    let descriptions = list(v, "descriptions")
        .iter()
        .map(|d| TypeDescription::from_json_text(&d.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut device = Device::new(DeviceInput {
        seed: SigningSeed::new(sized(v, "seed")?),
        highest: required_version(v, "highest")?,
        siblings: key_list(v, "siblings")?,
        removed: key_list(v, "removed")?,
        others: key_list(v, "others")?,
        gone: key_list(v, "gone")?,
        refused: key_list(v, "refused")?,
        descriptions,
        offer_ids: text_list(v, "offer_ids"),
        request_ids: text_list(v, "request_ids"),
        forward_ids: text_list(v, "forward_ids"),
        relay: key_list(v, "relay")?,
        on_delete: on_delete(v.get("on_delete"), OnDelete::Delete)?,
        on_withdraw: on_delete(v.get("on_withdraw"), OnDelete::Delete)?,
    });
    for sender in list(v, "senders") {
        device.know(known_input(sender)?)?;
    }
    if let Some(Json::Object(accepted)) = v.get("accepted") {
        for (sibling, prints) in accepted {
            let sibling = key_of_name(sibling)?;
            for print in prints.as_array().map_or(&[][..], Vec::as_slice) {
                let print: [u8; 8] = bytes(Some(print))?
                    .try_into()
                    .map_err(|_| Failure::BadRequest("a fingerprint of 8 bytes".into()))?;
                device.accept_offered(&sibling, print);
            }
        }
    }
    if let Some(Json::Object(manifests)) = v.get("manifests") {
        for (sibling, m) in manifests {
            device.keep_manifest(key_of_name(sibling)?, bytes(Some(m))?);
        }
    }
    if let Some(Json::Object(passed)) = v.get("passed") {
        for (to, revisions) in passed {
            let to = key_of_name(to)?;
            if let Some(revisions) = revisions.as_object() {
                for (of, revision) in revisions {
                    device.passed_on(&to, key_of_name(of)?, number(revision)?);
                }
            }
        }
    }
    for record in list(v, "records") {
        device.hold(record_input(record)?);
    }
    for f in list(v, "forgotten") {
        let f = f
            .as_object()
            .ok_or_else(|| Failure::BadRequest("a forgotten sender is no object".into()))?;
        device.forgot(
            key(f.get("origin").unwrap_or(&Json::Null))?,
            key_list(f, "current")?,
            key_list(f, "removed")?,
        );
    }
    let mut shares = Vec::new();
    if let Some(Json::Object(of)) = v.get("shares") {
        for (id, senders) in of {
            for k in senders.as_array().map_or(&[][..], Vec::as_slice) {
                shares.push((id.clone(), key(k)?));
            }
        }
    }
    let mut stopped = Vec::new();
    for st in list(v, "stopped") {
        let st = st
            .as_object()
            .ok_or_else(|| Failure::BadRequest("a stop is no object".into()))?;
        let id = st.get("id").and_then(Json::as_str).map(str::to_owned);
        stopped.push((key(st.get("sender").unwrap_or(&Json::Null))?, id));
    }
    let mut answers = Vec::new();
    for a in list(v, "answers") {
        let a = a
            .as_object()
            .ok_or_else(|| Failure::BadRequest("an answer is no object".into()))?;
        answers.push((
            key(a.get("sender").unwrap_or(&Json::Null))?,
            string(a, "proposal_id")?.to_owned(),
            string(a, "answer")?.to_owned(),
        ));
    }
    device.begin_shares(&shares, &stopped, &answers);
    Ok(device)
}

/// A user's change of the input.
fn user_change(device: &mut Device, c: &Map<String, Json>) -> Result<Json, Failure> {
    let values = || -> Result<BTreeMap<String, Vec<u8>>, Failure> {
        object(c, "values")?
            .iter()
            .map(|(name, v)| Ok((name.clone(), bytes(Some(v))?)))
            .collect()
    };
    let action = match string(c, "action")? {
        "create" => Action::Create(values()?),
        "set" => Action::Set(values()?),
        "delete" => Action::Delete,
        "take_back" => Action::TakeBack,
        other => return Err(Failure::BadRequest(format!("no action {other}"))),
    };
    let (made, sent) = device.user_change(
        string(c, "id")?,
        string(c, "type")?,
        action,
        sized(c, "schema")?,
    )?;
    Ok(json!({"made": made, "sent": messages(&sent)}))
}

/// A change of the user to the owner's layer of a received record.
fn layer_change(device: &mut Device, c: &Map<String, Json>) -> Result<Json, Failure> {
    let values = object(c, "values").ok();
    let action = match string(c, "action")? {
        "set" => LayerAction::Set(
            values
                .into_iter()
                .flatten()
                .map(|(name, v)| Ok((name.clone(), bytes(Some(v))?)))
                .collect::<Result<_, Failure>>()?,
        ),
        "discard" => LayerAction::Discard(
            values
                .into_iter()
                .flatten()
                .map(|(n, _)| n.clone())
                .collect(),
        ),
        "delete" => LayerAction::Delete,
        "take_back" => LayerAction::TakeBack,
        "keep" => LayerAction::Keep,
        "give_up" => LayerAction::GiveUp,
        other => return Err(Failure::BadRequest(format!("no action {other}"))),
    };
    let (made, sent) = device
        .layer_change(
            &key(c.get("sender").unwrap_or(&Json::Null))?,
            string(c, "id")?,
            &action,
        )
        .map_err(|e| Failure::BadRequest(format!("{e:?}")))?;
    Ok(json!({"made": made, "sent": messages(&sent)}))
}

/// Messages as hexadecimal strings.
fn messages(sent: &[Vec<u8>]) -> Vec<String> {
    sent.iter().map(|m| hex(m)).collect()
}

/// Keys as hexadecimal strings.
fn key_texts(keys: &[Key]) -> Vec<String> {
    keys.iter().map(|k| hex(k)).collect()
}

/// What a query shows of a record of the set.
fn record_json(view: Option<RecordView>) -> Json {
    let Some(view) = view else {
        return Json::Null;
    };
    let siblings: Map<String, Json> = view
        .siblings
        .iter()
        .map(|(sibling, known, delivered, removal, _)| {
            let mut delivered = delivered.clone();
            delivered.sort();
            (
                hex(sibling),
                json!({"known": known, "delivered": delivered, "removal": removal}),
            )
        })
        .collect();
    let held = &view.held;
    json!({
        "type": held.type_name,
        "state": sync_state_json(&held.full.state, None),
        "sibling_stamp": text_of(held.sibling_stamp),
        "to_pass": text_of(held.to_pass),
        "incomplete": held.incomplete,
        "held_back": view.held_back,
        "siblings": siblings,
    })
}

/// One step of the session: its answer.
fn play(device: &mut Device, step: &Map<String, Json>) -> Result<Json, Failure> {
    let now_ms = match step.get("now_ms") {
        None => 0,
        Some(n) => number(n)?,
    };
    let r = list(step, "r")
        .iter()
        .map(|r| super::random_part(Some(r), "r"))
        .collect::<Result<Vec<_>, _>>()?;
    device.at(now_ms, r);
    let mut answer = if let Some(m) = step.get("receive") {
        let connection = match step.get("from") {
            None => None,
            Some(from) => Some(key(from)?),
        };
        let receipt = device.receive(&bytes(Some(m))?, connection)?;
        json!({"outcome": receipt.outcome, "sent": messages(&receipt.sent)})
    } else if let Some(Json::Object(c)) = step.get("change") {
        if c.contains_key("sender") {
            layer_change(device, c)?
        } else {
            user_change(device, c)?
        }
    } else if let Some(m) = step.get("take") {
        let text = step.get("schema").and_then(Json::as_str);
        let (taken, sent) = device
            .take(&bytes(Some(m))?, text, flag(step, "file"))
            .map_err(|e| Failure::BadRequest(format!("a take the device refuses: {e:?}")))?;
        let mut answer = match taken {
            Taken::Kept(taken) => json!({"taken": taken}),
            Taken::Record {
                outcome,
                kept_fields,
            } => json!({"outcome": outcome, "kept_fields": kept_fields}),
        };
        if let Some(object) = answer.as_object_mut() {
            object.insert("sent".into(), json!(messages(&sent)));
        }
        answer
    } else if let Some(k) = step.get("forget") {
        json!({"sent": messages(&device.forget(&key(k)?))})
    } else if let Some(Json::Object(a)) = step.get("answer") {
        let (made, sent) = device
            .answer_proposal(
                &key(a.get("sender").unwrap_or(&Json::Null))?,
                string(a, "proposal_id")?,
                string(a, "answer")?,
            )
            .map_err(|e| Failure::BadRequest(format!("{e:?}")))?;
        json!({"made": made, "sent": messages(&sent)})
    } else if let Some(Json::Object(a)) = step.get("answered") {
        let sent = device
            .answered_proposal(
                &key(a.get("sender").unwrap_or(&Json::Null))?,
                string(a, "proposal_id")?,
                string(a, "answer")?,
            )
            .map_err(|e| Failure::BadRequest(format!("{e:?}")))?;
        json!({"sent": messages(&sent)})
    } else if let Some(Json::Object(a)) = step.get("stop") {
        let sent = device
            .stop(
                &key(a.get("sender").unwrap_or(&Json::Null))?,
                a.get("id").and_then(Json::as_str),
            )
            .map_err(|e| Failure::BadRequest(format!("{e:?}")))?;
        json!({"sent": messages(&sent)})
    } else if let Some(Json::Object(a)) = step.get("share") {
        let sent = device
            .share(
                string(a, "id")?,
                &key(a.get("sender").unwrap_or(&Json::Null))?,
                flag(a, "shared"),
            )
            .map_err(|e| Failure::BadRequest(format!("{e:?}")))?;
        json!({"sent": messages(&sent)})
    } else if let Some(k) = step.get("proposals") {
        return Ok(device.query_proposals(&key(k)?));
    } else if let (Some(k), true) = (step.get("sender"), step.contains_key("query")) {
        let rid = step.get("query").and_then(Json::as_str);
        return Ok(device.query_received(&key(k)?, rid));
    } else if let Some(m) = step.get("file_record") {
        let (taken, sent) = device.file_record(&bytes(Some(m))?, string(step, "schema")?)?;
        json!({"taken": taken, "sent": messages(&sent)})
    } else if step.contains_key("flush_acks") {
        json!({"sent": messages(&device.flush_acks()?)})
    } else if let Some(sibling) = step.get("add") {
        json!({"sent": messages(&device.add(key(sibling)?)?)})
    } else if let Some(sibling) = step.get("remove") {
        let (sent, now) = device.remove(&key(sibling)?, flag(step, "move"));
        json!({"sent": messages(&sent), "introduced": key_texts(&now)})
    } else if step.contains_key("senders_kept") {
        json!({"sent": [], "introduced": key_texts(&device.senders_kept())})
    } else if let Some(sibling) = step.get("reconnect") {
        json!({"sent": messages(&device.reconnect(&key(sibling)?)?)})
    } else if step.contains_key("days") {
        json!({"sent": messages(&device.days(integer(step, "days")?)?)})
    } else if let Some(Json::Object(backup)) = step.get("restore") {
        let records = list(backup, "records")
            .iter()
            .map(|r| {
                record_input(r).map(|mut r| {
                    r.siblings.clear();
                    r
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut acted = BTreeMap::new();
        if let Some(Json::Object(of)) = backup.get("acted") {
            for (sibling, ids) in of {
                let ids: Vec<String> = ids
                    .as_array()
                    .map_or(&[][..], Vec::as_slice)
                    .iter()
                    .filter_map(Json::as_str)
                    .map(str::to_owned)
                    .collect();
                acted.insert(key_of_name(sibling)?, ids);
            }
        }
        let senders = list(backup, "senders")
            .iter()
            .map(known_input)
            .collect::<Result<Vec<_>, _>>()?;
        let sent = device.restore(
            required_version(backup, "highest")?,
            records,
            &acted,
            senders,
            &key_list(backup, "refused")?,
        )?;
        json!({"sent": messages(&sent)})
    } else if step.contains_key("query") && !step.contains_key("sender") {
        let requests: Map<String, Json> = device
            .requests()
            .into_iter()
            .map(|(k, id)| (hex(&k), json!(id)))
            .collect();
        let rid = string(step, "query")?;
        return Ok(json!({
            "record": record_json(device.query(rid)),
            "highest": device.highest().to_string(),
            "requests": requests,
        }));
    } else {
        return Err(Failure::BadRequest("a step that is not played yet".into()));
    };
    device.tidy_proposals();
    let passed: Vec<Json> = device
        .take_passed()
        .into_iter()
        .map(|(to, m)| json!({"to": hex(&to), "manifest": hex(&m)}))
        .collect();
    if let Some(object) = answer.as_object_mut() {
        object.insert("passed".into(), Json::Array(passed));
    }
    Ok(answer)
}

/// A store in memory, which the device of a session is kept in between its steps.
#[derive(Default)]
struct Kept(BTreeMap<String, Vec<u8>>);

impl Store for Kept {
    type Error = std::convert::Infallible;

    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.0.get(key).cloned())
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), Self::Error> {
        self.0.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete(&mut self, key: &str) -> Result<(), Self::Error> {
        self.0.remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, Self::Error> {
        Ok(self
            .0
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn transaction<T>(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<T, crate::Error>,
    ) -> Result<T, crate::Error> {
        body(self)
    }
}

/// `siblings` (section 5.14): the answer of each step. After each step the device is
/// saved into a store and read back from it, as the library keeps it.
pub(super) fn siblings(input: &Map<String, Json>) -> Result<Json, Failure> {
    let device = device_of(object(input, "device")?)?;
    let mut store = Kept::default();
    device.save(&mut store, &BTreeMap::new())?;
    let (mut device, mut snapshot) = Device::load(&store, device.into_transient())?;
    let mut steps = Vec::new();
    for step in list(input, "steps") {
        let step = step
            .as_object()
            .ok_or_else(|| Failure::BadRequest("a step is no object".into()))?;
        steps.push(play(&mut device, step)?);
        device.save(&mut store, &snapshot)?;
        (device, snapshot) = Device::load(&store, device.into_transient())?;
    }
    Ok(json!({"steps": steps}))
}
