//! Shell services: the `org.freedesktop.Notifications` server.
//!
//! Pure-Rust D-Bus (platform::dbus codec + dbus_client session-bus
//! connection; no crates, per ADR 0002 — D-Bus is an OS protocol).
//! The protocol handler ([`NotificationService`]) is pure and
//! unit-tested without a bus; [`spawn_notification_server`] runs it
//! on a thread against the real session bus and forwards events to
//! the shell UI over channels.
//!
//! Implemented (Desktop Notifications Specification 1.2):
//! `GetCapabilities`, `Notify` (replaces_id, actions, hints:
//! urgency/category/desktop-entry/image-path/resident/transient),
//! `CloseNotification`, `GetServerInformation`, signals
//! `NotificationClosed` (1 expired, 2 dismissed, 3 CloseNotification)
//! and `ActionInvoked`, plus Introspectable. Body markup is
//! stripped to text (capability `body-markup`). Not implemented:
//! `image-data` hint rendering, sound hints, ActivationToken.
//!
//! Ownership policy: request the well-known name with
//! DO_NOT_QUEUE, so an existing daemon (GNOME/KDE/dunst) is never
//! stolen from; the shell then runs with local notifications only
//! and says so in its status line. `CRABBY_NOTIFICATIONS_REPLACE=1`
//! opts into REPLACE_EXISTING for Crabby-as-the-desktop sessions.

use platform::dbus::{Message, MessageType, Value, FLAG_NO_REPLY_EXPECTED};

use crate::{Notification, NotificationAction, NotificationCenter, Urgency};

pub const NOTIFICATIONS_NAME: &str = "org.freedesktop.Notifications";
pub const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
pub const CAPABILITIES: &[&str] = &["actions", "body", "body-markup", "persistence"];
/// Server-chosen lifetimes when expire_timeout = -1.
pub const DEFAULT_TIMEOUT_LOW_MS: i64 = 4_000;
pub const DEFAULT_TIMEOUT_NORMAL_MS: i64 = 8_000;

const INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.Notifications">
    <method name="GetCapabilities"><arg name="capabilities" type="as" direction="out"/></method>
    <method name="Notify">
      <arg name="app_name" type="s" direction="in"/>
      <arg name="replaces_id" type="u" direction="in"/>
      <arg name="app_icon" type="s" direction="in"/>
      <arg name="summary" type="s" direction="in"/>
      <arg name="body" type="s" direction="in"/>
      <arg name="actions" type="as" direction="in"/>
      <arg name="hints" type="a{sv}" direction="in"/>
      <arg name="expire_timeout" type="i" direction="in"/>
      <arg name="id" type="u" direction="out"/>
    </method>
    <method name="CloseNotification"><arg name="id" type="u" direction="in"/></method>
    <method name="GetServerInformation">
      <arg name="name" type="s" direction="out"/>
      <arg name="vendor" type="s" direction="out"/>
      <arg name="version" type="s" direction="out"/>
      <arg name="spec_version" type="s" direction="out"/>
    </method>
    <signal name="NotificationClosed">
      <arg name="id" type="u"/><arg name="reason" type="u"/>
    </signal>
    <signal name="ActionInvoked">
      <arg name="id" type="u"/><arg name="action_key" type="s"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml" type="s" direction="out"/></method>
  </interface>
</node>
"#;

/// Events the server thread forwards to the shell UI.
#[derive(Clone, Debug, PartialEq)]
pub enum ServiceEvent {
    /// A notification was posted/replaced (already in the center
    /// the UI mirrors; `suppressed` = Do Not Disturb hid the toast).
    Posted {
        notification: Notification,
        suppressed: bool,
    },
    Closed {
        id: u32,
        reason: u32,
    },
    /// Human-readable server state for the status line.
    Status(String),
    /// Unity LauncherEntry progress/badge update
    /// (com.canonical.Unity.LauncherEntry.Update): the real
    /// producer protocol behind taskbar progress bars/badges.
    LauncherEntry {
        app_uri: String,
        count: i64,
        count_visible: bool,
        progress: f64,
        progress_visible: bool,
        urgent: bool,
    },
}

/// Parse a com.canonical.Unity.LauncherEntry.Update signal
/// body: (s app_uri, a{sv} properties). Hostile values are
/// clamped/capped; unknown properties ignored.
pub fn parse_launcher_entry(values: &[Value]) -> Option<ServiceEvent> {
    let app_uri = match values.first() {
        Some(Value::String(u)) if u.len() <= 512 && !u.chars().any(|c| c.is_control()) => u.clone(),
        _ => return None,
    };
    let (mut count, mut count_visible, mut progress, mut progress_visible, mut urgent) =
        (0i64, false, 0.0f64, false, false);
    if let Some(Value::Array { items, .. }) = values.get(1) {
        for item in items.iter().take(32) {
            if let Value::DictEntry(k, v) = item {
                let (Value::String(key), Value::Variant { value, .. }) = (&**k, &**v) else {
                    continue;
                };
                match (key.as_str(), &**value) {
                    ("count", Value::Int64(n)) => count = (*n).clamp(0, 999_999),
                    ("count", Value::Int32(n)) => count = i64::from(*n).clamp(0, 999_999),
                    ("count-visible", Value::Bool(b)) => count_visible = *b,
                    ("progress", Value::Double(d)) if d.is_finite() => progress = d.clamp(0.0, 1.0),
                    ("progress-visible", Value::Bool(b)) => progress_visible = *b,
                    ("urgent", Value::Bool(b)) => urgent = *b,
                    _ => {}
                }
            }
        }
    }
    Some(ServiceEvent::LauncherEntry {
        app_uri,
        count,
        count_visible,
        progress,
        progress_visible,
        urgent,
    })
}

/// Commands the UI sends back to the server thread.
#[derive(Clone, Debug, PartialEq)]
pub enum ServiceCommand {
    InvokeAction { id: u32, action: String },
    Dismiss { id: u32 },
    SetDoNotDisturb(bool),
    Shutdown,
}

pub struct NotificationService {
    pub center: NotificationCenter,
    pub do_not_disturb: bool,
    next_serial: u32,
}

impl Default for NotificationService {
    fn default() -> Self {
        Self::new(NotificationCenter::default())
    }
}

fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}
fn hint<'a>(hints: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    hints.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}
fn hint_bool(hints: &[(String, Value)], key: &str) -> bool {
    matches!(hint(hints, key), Some(Value::Bool(true)))
}
fn hint_str<'a>(hints: &'a [(String, Value)], key: &str) -> Option<&'a str> {
    hint(hints, key).and_then(as_str)
}

/// Bidi/format characters that can spoof displayed notification
/// text (mirrors the spoof set in `core.rs`).
fn spoof_char(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{061c}'
            | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
    )
}

/// Strip the small HTML subset the spec allows in body/summary and
/// decode entities. Unknown tags are dropped, text kept. Control
/// and bidi/format spoof characters never survive — neither raw
/// nor smuggled in as a numeric entity (`&#x202E;`, `&#0;`) —
/// except a raw tab/newline, which is ordinary body formatting.
pub fn strip_markup(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '<' => {
                // <br> variants become a space; other tags vanish.
                let mut tag = String::new();
                for t in chars.by_ref() {
                    if t == '>' {
                        break;
                    }
                    tag.push(t);
                }
                if tag.trim().trim_end_matches('/').trim() == "br" {
                    out.push(' ');
                }
            }
            '&' => {
                let mut ent = String::new();
                while ent.len() <= 10 {
                    match chars.peek() {
                        Some(t) if t.is_ascii_alphanumeric() || *t == '#' => {
                            ent.push(*t);
                            chars.next();
                        }
                        _ => break,
                    }
                }
                let closed = chars.peek() == Some(&';') && !ent.is_empty();
                if closed {
                    chars.next();
                }
                if !closed {
                    out.push('&');
                    out.push_str(&ent);
                    continue;
                }
                match ent.as_str() {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" | "#39" => out.push('\''),
                    _ => {
                        if let Some(n) = ent
                            .strip_prefix("#x")
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                            .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                        {
                            if let Some(ch) = char::from_u32(n) {
                                if !ch.is_control() && !spoof_char(ch) {
                                    out.push(ch);
                                }
                                continue;
                            }
                        }
                        out.push('&');
                        out.push_str(&ent);
                        out.push(';');
                    }
                }
            }
            c => {
                if (!c.is_control() || matches!(c, '\t' | '\n')) && !spoof_char(c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

impl NotificationService {
    pub fn new(center: NotificationCenter) -> Self {
        Self {
            center,
            do_not_disturb: false,
            next_serial: 1,
        }
    }
    fn serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }
    fn signal(&mut self, member: &str, args: &[Value]) -> Option<Message> {
        Message::signal(
            self.serial(),
            NOTIFICATIONS_PATH,
            NOTIFICATIONS_NAME,
            member,
            args,
        )
        .ok()
    }
    fn reply(&mut self, call: &Message, args: &[Value]) -> Option<Message> {
        if call.flags & FLAG_NO_REPLY_EXPECTED != 0 {
            return None;
        }
        Message::method_return(
            self.serial(),
            call.serial,
            call.fields.sender.as_deref(),
            args,
        )
        .ok()
    }
    fn error(&mut self, call: &Message, name: &str, msg: &str) -> Option<Message> {
        if call.flags & FLAG_NO_REPLY_EXPECTED != 0 {
            return None;
        }
        Message::error(
            self.serial(),
            call.serial,
            call.fields.sender.as_deref(),
            name,
            msg,
        )
        .ok()
    }

    /// Handle one incoming message. Returns (outgoing bus messages,
    /// UI events). Non-method-calls are ignored.
    pub fn handle(&mut self, msg: &Message, now_ms: i64) -> (Vec<Message>, Vec<ServiceEvent>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        if msg.message_type != MessageType::MethodCall {
            return (out, events);
        }
        let path = msg.fields.path.as_deref().unwrap_or("");
        let iface = msg.fields.interface.as_deref().unwrap_or("");
        let member = msg.fields.member.as_deref().unwrap_or("");
        let mut push = |m: Option<Message>| {
            if let Some(m) = m {
                out.push(m);
            }
        };
        if iface == "org.freedesktop.DBus.Introspectable" && member == "Introspect" {
            let xml = if path == NOTIFICATIONS_PATH {
                INTROSPECT_XML
            } else {
                "<node><node name=\"org\"/></node>\n"
            };
            push(self.reply(msg, &[Value::String(xml.into())]));
            return (out, events);
        }
        if path != NOTIFICATIONS_PATH {
            push(self.error(
                msg,
                "org.freedesktop.DBus.Error.UnknownObject",
                "no such object path",
            ));
            return (out, events);
        }
        if iface == "org.freedesktop.DBus.Properties" {
            match member {
                "GetAll" => push(self.reply(msg, &[Value::dict("s", "v", Vec::new())])),
                _ => push(self.error(
                    msg,
                    "org.freedesktop.DBus.Error.UnknownProperty",
                    "Crabby Shell notifications expose no properties",
                )),
            }
            return (out, events);
        }
        if !iface.is_empty() && iface != NOTIFICATIONS_NAME {
            push(self.error(
                msg,
                "org.freedesktop.DBus.Error.UnknownInterface",
                "unknown interface",
            ));
            return (out, events);
        }
        let args = match msg.body_values() {
            Ok(a) => a,
            Err(e) => {
                push(self.error(
                    msg,
                    "org.freedesktop.DBus.Error.InvalidArgs",
                    &e.to_string(),
                ));
                return (out, events);
            }
        };
        match member {
            "GetCapabilities" => {
                let caps = CAPABILITIES
                    .iter()
                    .map(|c| Value::String((*c).into()))
                    .collect();
                push(self.reply(msg, &[Value::array("s", caps)]));
            }
            "GetServerInformation" => {
                push(self.reply(
                    msg,
                    &[
                        Value::String("Crabby Shell".into()),
                        Value::String("CrabbyFiles".into()),
                        Value::String(env!("CARGO_PKG_VERSION").into()),
                        Value::String("1.2".into()),
                    ],
                ));
            }
            "Notify" => match self.notify(&args, msg.fields.sender.as_deref(), now_ms) {
                Ok((id, event)) => {
                    events.push(event);
                    push(self.reply(msg, &[Value::UInt32(id)]));
                }
                Err(e) => push(self.error(msg, "org.freedesktop.DBus.Error.InvalidArgs", &e)),
            },
            "CloseNotification" => {
                let id = match args.first() {
                    Some(Value::UInt32(id)) => *id,
                    _ => {
                        push(self.error(
                            msg,
                            "org.freedesktop.DBus.Error.InvalidArgs",
                            "CloseNotification expects (u)",
                        ));
                        return (out, events);
                    }
                };
                if self.center.dismiss(u64::from(id)) {
                    push(self.signal("NotificationClosed", &[Value::UInt32(id), Value::UInt32(3)]));
                    events.push(ServiceEvent::Closed { id, reason: 3 });
                }
                push(self.reply(msg, &[]));
            }
            _ => push(self.error(
                msg,
                "org.freedesktop.DBus.Error.UnknownMethod",
                "unknown method",
            )),
        }
        (out, events)
    }

    fn notify(
        &mut self,
        args: &[Value],
        sender: Option<&str>,
        now_ms: i64,
    ) -> Result<(u32, ServiceEvent), String> {
        // Notify(s app, u replaces, s icon, s summary, s body,
        //        as actions, a{sv} hints, i expire) -> u
        if args.len() != 8 {
            return Err(format!("Notify expects 8 args, got {}", args.len()));
        }
        let app = as_str(&args[0]).ok_or("app_name must be s")?;
        let replaces = match &args[1] {
            Value::UInt32(u) => *u,
            _ => return Err("replaces_id must be u".into()),
        };
        let icon = as_str(&args[2]).ok_or("app_icon must be s")?;
        let summary = as_str(&args[3]).ok_or("summary must be s")?;
        let body = as_str(&args[4]).ok_or("body must be s")?;
        let action_strs: Vec<String> = match &args[5] {
            Value::Array { items, .. } => items
                .iter()
                .map(|v| as_str(v).map(str::to_string))
                .collect::<Option<_>>()
                .ok_or("actions must be as")?,
            _ => return Err("actions must be as".into()),
        };
        let hints: Vec<(String, Value)> = match &args[6] {
            Value::Array { items, .. } => items
                .iter()
                .map(|v| match v {
                    Value::DictEntry(k, val) => {
                        let key = as_str(k)?.to_string();
                        let value = match &**val {
                            Value::Variant { value, .. } => (**value).clone(),
                            other => other.clone(),
                        };
                        Some((key, value))
                    }
                    _ => None,
                })
                .collect::<Option<_>>()
                .ok_or("hints must be a{sv}")?,
            _ => return Err("hints must be a{sv}".into()),
        };
        let expire = match &args[7] {
            Value::Int32(i) => *i,
            _ => return Err("expire_timeout must be i".into()),
        };
        let urgency = match hint(&hints, "urgency") {
            Some(Value::Byte(0)) => Urgency::Low,
            Some(Value::Byte(2)) => Urgency::Critical,
            _ => Urgency::Normal,
        };
        let expires_at_ms = match expire {
            0 => None,
            t if t > 0 => Some(now_ms + i64::from(t)),
            _ => match urgency {
                Urgency::Low => Some(now_ms + DEFAULT_TIMEOUT_LOW_MS),
                Urgency::Normal => Some(now_ms + DEFAULT_TIMEOUT_NORMAL_MS),
                Urgency::Critical => None,
            },
        };
        let actions: Vec<NotificationAction> = action_strs
            .chunks(2)
            .filter(|c| c.len() == 2)
            .take(16)
            .filter_map(|c| {
                NotificationAction::new(&c[0], &truncate_chars(&strip_markup(&c[1]), 40))
            })
            .collect();
        let suppressed = self.do_not_disturb && urgency != Urgency::Critical;
        let mut n = Notification::new(
            u64::from(replaces),
            if app.trim().is_empty() {
                "Unknown"
            } else {
                app.trim()
            },
            &truncate_chars(&strip_markup(summary), 512),
            &truncate_chars(&strip_markup(body), 4096),
            urgency,
            now_ms / 1000,
        );
        n.icon = if icon.is_empty() {
            hint_str(&hints, "image-path").unwrap_or("").to_string()
        } else {
            icon.to_string()
        };
        n.actions = actions;
        n.category = hint_str(&hints, "category").unwrap_or("").to_string();
        n.resident = hint_bool(&hints, "resident");
        n.transient = hint_bool(&hints, "transient");
        n.expires_at_ms = expires_at_ms;
        n.sender = sender.unwrap_or("").to_string();
        n.read = suppressed;
        self.center.upsert(n.clone());
        // upsert assigns an id when replaces_id was 0.
        let stored = self.center.items().first().cloned().unwrap_or(n);
        Ok((
            stored.id as u32,
            ServiceEvent::Posted {
                notification: stored,
                suppressed,
            },
        ))
    }

    /// UI invoked an action: emit ActionInvoked, close unless
    /// resident (reason 2, dismissed by user).
    pub fn invoke_action(&mut self, id: u32, action: &str) -> (Vec<Message>, Vec<ServiceEvent>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        let Some(n) = self.center.get(u64::from(id)).cloned() else {
            return (out, events);
        };
        // Only actions the notification declared may be
        // invoked (proof22): a forged key must not emit
        // ActionInvoked to the sender or close it.
        if !n.actions.iter().any(|a| a.id == action) {
            return (out, events);
        }
        if let Some(m) = self.signal(
            "ActionInvoked",
            &[Value::UInt32(id), Value::String(action.into())],
        ) {
            out.push(m);
        }
        if !n.resident {
            self.center.dismiss(u64::from(id));
            if let Some(m) =
                self.signal("NotificationClosed", &[Value::UInt32(id), Value::UInt32(2)])
            {
                out.push(m);
            }
            events.push(ServiceEvent::Closed { id, reason: 2 });
        }
        (out, events)
    }

    pub fn dismiss(&mut self, id: u32) -> (Vec<Message>, Vec<ServiceEvent>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        if self.center.dismiss(u64::from(id)) {
            if let Some(m) =
                self.signal("NotificationClosed", &[Value::UInt32(id), Value::UInt32(2)])
            {
                out.push(m);
            }
            events.push(ServiceEvent::Closed { id, reason: 2 });
        }
        (out, events)
    }

    /// Expire due notifications (reason 1).
    pub fn tick(&mut self, now_ms: i64) -> (Vec<Message>, Vec<ServiceEvent>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        for id in self.center.expire_due(now_ms) {
            if let Some(m) = self.signal(
                "NotificationClosed",
                &[Value::UInt32(id as u32), Value::UInt32(1)],
            ) {
                out.push(m);
            }
            events.push(ServiceEvent::Closed {
                id: id as u32,
                reason: 1,
            });
        }
        (out, events)
    }
}

#[cfg(unix)]
mod server {
    use super::*;
    use platform::dbus_client::{session_bus_addresses, Connection};
    use std::sync::mpsc::{Receiver, Sender};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Run the server on a thread. Status/posted/closed events go
    /// to `events`; UI commands arrive on `commands`. The thread
    /// exits on Shutdown, bus loss, or when another daemon already
    /// owns the name (reported via Status, never stolen unless
    /// `replace_existing`).
    pub fn spawn_notification_server(
        mut service: NotificationService,
        events: Sender<ServiceEvent>,
        commands: Receiver<ServiceCommand>,
        replace_existing: bool,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut conn = match session_bus_addresses().and_then(|a| Connection::connect_any(&a)) {
                Ok(c) => c,
                Err(e) => {
                    let _ = events.send(ServiceEvent::Status(format!(
                        "Notifications: no session bus ({e}); local alerts only"
                    )));
                    return;
                }
            };
            // DO_NOT_QUEUE=4, REPLACE_EXISTING=2.
            let flags = if replace_existing { 2 | 4 } else { 4 };
            match conn.request_name(NOTIFICATIONS_NAME, flags) {
                Ok(1) | Ok(4) => {
                    let _ = events.send(ServiceEvent::Status(
                        "Notifications: Crabby Shell is the notification server".into(),
                    ));
                }
                Ok(code) => {
                    // Another daemon owns notifications; keep the
                    // connection for LauncherEntry progress/badge
                    // signals (bus won't deliver Notify calls to
                    // a name we don't own).
                    let _ = events.send(ServiceEvent::Status(format!(
                        "Notifications: another server owns {NOTIFICATIONS_NAME} \
                         (reply {code}); local alerts only"
                    )));
                }
                Err(e) => {
                    let _ = events.send(ServiceEvent::Status(format!(
                        "Notifications: RequestName failed ({e}); local alerts only"
                    )));
                    return;
                }
            }
            let _ = conn.add_match(
                "type='signal',interface='com.canonical.Unity.LauncherEntry',member='Update'",
            );
            let mut last_tick = now_ms();
            loop {
                // UI commands first (non-blocking drain).
                loop {
                    match commands.try_recv() {
                        Ok(ServiceCommand::Shutdown) => return,
                        Ok(ServiceCommand::SetDoNotDisturb(dnd)) => {
                            service.do_not_disturb = dnd;
                        }
                        Ok(ServiceCommand::InvokeAction { id, action }) => {
                            let (out, ev) = service.invoke_action(id, &action);
                            for m in &out {
                                let _ = conn.send(m);
                            }
                            for e in ev {
                                let _ = events.send(e);
                            }
                        }
                        Ok(ServiceCommand::Dismiss { id }) => {
                            let (out, ev) = service.dismiss(id);
                            for m in &out {
                                let _ = conn.send(m);
                            }
                            for e in ev {
                                let _ = events.send(e);
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => break,
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                    }
                }
                match conn.recv_message(Duration::from_millis(100)) {
                    Ok(Some(msg)) => {
                        if msg.message_type == MessageType::Signal
                            && msg.fields.member.as_deref() == Some("NameLost")
                        {
                            let _ = events.send(ServiceEvent::Status(
                                "Notifications: name lost to another server; local alerts only"
                                    .into(),
                            ));
                            return;
                        }
                        if msg.message_type == MessageType::Signal
                            && msg.fields.interface.as_deref()
                                == Some("com.canonical.Unity.LauncherEntry")
                            && msg.fields.member.as_deref() == Some("Update")
                        {
                            if let Some(ev) =
                                parse_launcher_entry(&msg.body_values().unwrap_or_default())
                            {
                                let _ = events.send(ev);
                            }
                            continue;
                        }
                        let (out, ev) = service.handle(&msg, now_ms());
                        for m in &out {
                            if conn.send(m).is_err() {
                                return;
                            }
                        }
                        for e in ev {
                            let _ = events.send(e);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let _ = events.send(ServiceEvent::Status(format!(
                            "Notifications: bus connection lost ({e})"
                        )));
                        return;
                    }
                }
                let now = now_ms();
                if now - last_tick >= 250 {
                    last_tick = now;
                    let (out, ev) = service.tick(now);
                    for m in &out {
                        let _ = conn.send(m);
                    }
                    for e in ev {
                        let _ = events.send(e);
                    }
                }
            }
        })
    }
}
#[cfg(unix)]
pub use server::{now_ms, spawn_notification_server};

#[cfg(test)]
mod tests {
    use super::*;
    use platform::dbus::Value as V;

    fn call(member: &str, args: &[V]) -> Message {
        let mut m = Message::method_call(
            42,
            Some(NOTIFICATIONS_NAME),
            NOTIFICATIONS_PATH,
            Some(NOTIFICATIONS_NAME),
            member,
            args,
        )
        .unwrap();
        m.fields.sender = Some(":1.99".into());
        m
    }
    fn notify_args(replaces: u32, summary: &str, expire: i32) -> Vec<V> {
        vec![
            V::String("Files".into()),
            V::UInt32(replaces),
            V::String("crabbyfiles".into()),
            V::String(summary.into()),
            V::String("<b>3</b> files &amp; folders".into()),
            V::array(
                "s",
                vec![V::String("default".into()), V::String("Open".into())],
            ),
            V::dict(
                "s",
                "v",
                vec![(V::String("urgency".into()), V::variant(V::Byte(2)).unwrap())],
            ),
            V::Int32(expire),
        ]
    }

    #[test]
    fn launcher_entry_parse_clamps_hostile() {
        let ev = parse_launcher_entry(&[
            V::String("application://firefox.desktop".into()),
            V::dict(
                "s",
                "v",
                vec![
                    (V::String("count".into()), V::variant(V::Int64(-5)).unwrap()),
                    (
                        V::String("count-visible".into()),
                        V::variant(V::Bool(true)).unwrap(),
                    ),
                    (
                        V::String("progress".into()),
                        V::variant(V::Double(7.5)).unwrap(),
                    ),
                    (
                        V::String("progress-visible".into()),
                        V::variant(V::Bool(true)).unwrap(),
                    ),
                    (
                        V::String("urgent".into()),
                        V::variant(V::Bool(true)).unwrap(),
                    ),
                ],
            ),
        ])
        .unwrap();
        assert_eq!(
            ev,
            ServiceEvent::LauncherEntry {
                app_uri: "application://firefox.desktop".into(),
                count: 0,
                count_visible: true,
                progress: 1.0,
                progress_visible: true,
                urgent: true,
            }
        );
        assert!(parse_launcher_entry(&[V::String("bad\u{7}".into())]).is_none());
        assert!(parse_launcher_entry(&[]).is_none());
    }

    #[test]
    fn markup_stripping() {
        assert_eq!(strip_markup("<b>hi</b> &amp; <i>bye</i>"), "hi & bye");
        assert_eq!(strip_markup("a<br/>b &lt;x&gt; &#65;"), "a b <x> A");
        assert_eq!(strip_markup("plain & simple"), "plain & simple");
    }

    #[test]
    fn notify_replace_close_flow() {
        let mut svc = NotificationService::default();
        let (out, ev) = svc.handle(&call("Notify", &notify_args(0, "Done", -1)), 1_000_000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].message_type, MessageType::MethodReturn);
        assert_eq!(out[0].fields.reply_serial, Some(42));
        let id = match out[0].body_values().unwrap()[0] {
            V::UInt32(id) => id,
            ref other => panic!("{other:?}"),
        };
        assert!(id > 0);
        match &ev[0] {
            ServiceEvent::Posted {
                notification,
                suppressed,
            } => {
                assert_eq!(notification.title, "Done");
                assert_eq!(notification.body, "3 files & folders");
                assert_eq!(notification.urgency, Urgency::Critical);
                assert_eq!(notification.expires_at_ms, None); // critical: no default expiry
                assert_eq!(notification.actions.len(), 1);
                assert!(!suppressed);
            }
            other => panic!("{other:?}"),
        }
        // Replace keeps the id, updates content, no duplicate.
        let (out, _) = svc.handle(
            &call("Notify", &notify_args(id, "Done v2", 5000)),
            1_001_000,
        );
        assert_eq!(out[0].body_values().unwrap()[0], V::UInt32(id));
        assert_eq!(svc.center.items().len(), 1);
        assert_eq!(svc.center.items()[0].title, "Done v2");
        assert_eq!(svc.center.items()[0].expires_at_ms, Some(1_006_000));
        // Expiry emits NotificationClosed reason 1.
        let (out, ev) = svc.tick(1_006_000);
        assert_eq!(out[0].fields.member.as_deref(), Some("NotificationClosed"));
        assert_eq!(ev[0], ServiceEvent::Closed { id, reason: 1 });
        assert!(svc.center.items().is_empty());
    }

    #[test]
    fn capabilities_info_introspect_and_errors() {
        let mut svc = NotificationService::default();
        let (out, _) = svc.handle(&call("GetCapabilities", &[]), 0);
        let caps = out[0].body_values().unwrap();
        assert!(format!("{caps:?}").contains("persistence"));
        let (out, _) = svc.handle(&call("GetServerInformation", &[]), 0);
        let info = out[0].body_values().unwrap();
        assert_eq!(info[0], V::String("Crabby Shell".into()));
        assert_eq!(info[3], V::String("1.2".into()));
        let mut m = call("Introspect", &[]);
        m.fields.interface = Some("org.freedesktop.DBus.Introspectable".into());
        let (out, _) = svc.handle(&m, 0);
        assert!(format!("{:?}", out[0].body_values().unwrap()).contains("Notify"));
        let (out, _) = svc.handle(&call("Bogus", &[]), 0);
        assert_eq!(out[0].message_type, MessageType::Error);
        assert_eq!(
            out[0].fields.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.UnknownMethod")
        );
        let (out, _) = svc.handle(&call("Notify", &[V::String("x".into())]), 0);
        assert_eq!(
            out[0].fields.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
        // CloseNotification on unknown id still replies (spec).
        let (out, ev) = svc.handle(&call("CloseNotification", &[V::UInt32(999)]), 0);
        assert_eq!(out[0].message_type, MessageType::MethodReturn);
        assert!(ev.is_empty());
    }

    #[test]
    fn action_invoked_and_dnd() {
        let mut svc = NotificationService::default();
        svc.do_not_disturb = true;
        let mut args = notify_args(0, "Quiet", 0);
        // Downgrade urgency to normal so DND suppresses it.
        args[6] = V::dict("s", "v", vec![]);
        let (_, ev) = svc.handle(&call("Notify", &args), 0);
        match &ev[0] {
            ServiceEvent::Posted {
                notification,
                suppressed,
            } => {
                assert!(*suppressed && notification.read);
            }
            other => panic!("{other:?}"),
        }
        let id = svc.center.items()[0].id as u32;
        let (out, ev) = svc.invoke_action(id, "default");
        assert_eq!(out[0].fields.member.as_deref(), Some("ActionInvoked"));
        assert_eq!(out[1].fields.member.as_deref(), Some("NotificationClosed"));
        assert_eq!(ev[0], ServiceEvent::Closed { id, reason: 2 });
        assert!(svc.center.items().is_empty());
    }
}

#[cfg(all(test, unix))]
mod integration_tests {
    use super::*;
    use platform::dbus::Value as V;
    use platform::dbus_client::{parse_bus_addresses, Connection};
    use std::io::{BufRead, BufReader};
    use std::time::Duration;

    /// Spawn a private dbus-daemon; returns (child, address).
    pub fn spawn_bus() -> Option<(std::process::Child, String)> {
        let mut child = std::process::Command::new("dbus-daemon")
            .args(["--session", "--print-address=1", "--nofork"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take()?;
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).ok()?;
        let addr = line.trim().to_string();
        if addr.is_empty() {
            let _ = child.kill();
            return None;
        }
        Some((child, addr))
    }

    /// Real bus: Notify -> id, UI InvokeAction -> ActionInvoked +
    /// NotificationClosed(2) signals reach the sender.
    /// Run: cargo test -p crabby-shell -- --ignored --test-threads=1
    #[test]
    #[ignore = "spawns dbus-daemon; run manually"]
    fn notifications_over_real_bus() {
        let Some((mut bus, addr)) = spawn_bus() else {
            return;
        };
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &addr);
        let (events_tx, events_rx) = std::sync::mpsc::channel();
        let (cmds_tx, cmds_rx) = std::sync::mpsc::channel();
        spawn_notification_server(NotificationService::default(), events_tx, cmds_rx, false);
        // Wait for ownership status.
        let status = events_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            matches!(status, ServiceEvent::Status(ref s) if s.contains("is the notification server")),
            "{status:?}"
        );
        let mut client = Connection::connect_any(&parse_bus_addresses(&addr).unwrap()).unwrap();
        client
            .add_match("type='signal',interface='org.freedesktop.Notifications'")
            .unwrap();
        let reply = client
            .call(
                Some(NOTIFICATIONS_NAME),
                NOTIFICATIONS_PATH,
                Some(NOTIFICATIONS_NAME),
                "Notify",
                &[
                    V::String("TestApp".into()),
                    V::UInt32(0),
                    V::String(String::new()),
                    V::String("Hello".into()),
                    V::String("body".into()),
                    V::array(
                        "s",
                        vec![V::String("default".into()), V::String("Open".into())],
                    ),
                    V::dict("s", "v", vec![]),
                    V::Int32(0),
                ],
            )
            .unwrap();
        let id = match reply[0] {
            V::UInt32(id) => id,
            ref other => panic!("{other:?}"),
        };
        assert!(id > 0);
        cmds_tx
            .send(ServiceCommand::InvokeAction {
                id,
                action: "default".into(),
            })
            .unwrap();
        let mut seen = Vec::new();
        for _ in 0..10 {
            if seen.len() >= 2 {
                break;
            }
            if let Ok(Some(msg)) = client.recv_message(Duration::from_secs(2)) {
                if msg.fields.interface.as_deref() == Some(NOTIFICATIONS_NAME) {
                    if let Some(member) = &msg.fields.member {
                        seen.push((member.clone(), msg.body_values().unwrap_or_default()));
                    }
                }
            }
        }
        assert_eq!(seen[0].0, "ActionInvoked");
        assert_eq!(seen[0].1[1], V::String("default".into()));
        assert_eq!(seen[1].0, "NotificationClosed");
        assert_eq!(seen[1].1[1], V::UInt32(2));
        let _ = cmds_tx.send(ServiceCommand::Shutdown);
        let _ = bus.kill();
    }
}

/// Test helper shared with capture::integration_tests.
#[cfg(all(test, unix))]
pub fn integration_bus_for_tests() -> Option<(std::process::Child, String)> {
    integration_tests::spawn_bus()
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_strip_markup_numeric_entities_cannot_inject_bidi_or_controls() {
        let out = strip_markup("pay &#x202E;evil&#0;&#x200B;now");
        assert!(
            !out.chars().any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}'..='\u{200f}')),
            "entity-decoded spoof/control chars survived: {out:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    use platform::dbus::Value as V;
    #[test]
    fn proof22_undeclared_notification_action_refused() {
        let mut svc = NotificationService::default();
        let mut m = Message::method_call(
            42,
            Some(NOTIFICATIONS_NAME),
            NOTIFICATIONS_PATH,
            Some(NOTIFICATIONS_NAME),
            "Notify",
            &[
                V::String("Files".into()),
                V::UInt32(0),
                V::String("crabbyfiles".into()),
                V::String("Hi".into()),
                V::String("body".into()),
                V::array(
                    "s",
                    vec![V::String("default".into()), V::String("Open".into())],
                ),
                V::dict("s", "v", vec![]),
                V::Int32(0),
            ],
        )
        .unwrap();
        m.fields.sender = Some(":1.99".into());
        let _ = svc.handle(&m, 0);
        let id = svc.center.items()[0].id as u32;
        let (msgs, events) = svc.invoke_action(id, "delete-everything");
        assert!(
            msgs.is_empty() && events.is_empty(),
            "forged action emitted"
        );
        assert!(
            svc.center.get(u64::from(id)).is_some(),
            "notification closed by forged action"
        );
    }
}

// ------------------------------------------------------------ Notify request planning

/// Scan bounds for the Notify planner, stricter than the
/// live handler: past a bound is truncated, never walked.
pub const MAX_NOTIFY_PLAN_TEXT_BYTES: usize = 16_384;
pub const MAX_NOTIFY_PLAN_HINTS: usize = 64;
pub const MAX_NOTIFY_PLAN_ACTION_STRINGS: usize = 128;
pub const MAX_NOTIFY_PLAN_EXISTING_IDS: usize = 4_096;
/// Action pairs the live handler considers before the
/// center keeps at most three valid, deduped actions.
const MAX_NOTIFY_PLAN_ACTION_PAIRS: usize = 16;

/// What a `replaces_id` would do against the current
/// center contents, mirroring `NotificationCenter::upsert`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacesPlan {
    New,
    ReplaceExisting { id: u32 },
    AdoptUnknownId { id: u32 },
}

/// Expiry outcome of a Notify request, mirroring the live
/// handler's `expire_timeout` handling exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpirePlan {
    Never,
    AtMs(i64),
}

/// Why a Notify argument vector cannot be planned. Field
/// names are static; no argument value is echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyPlanError {
    WrongArgCount { got: usize },
    WrongType { field: &'static str },
}

/// Read-only projection of one `Notify` call as counts
/// and flags only: no app/summary/body/category/hint text
/// appears, no bus or center is touched, no well-known
/// name is requested, and it is not wired into the live
/// handler yet. Markup is reported stripped to text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyPlan {
    pub replaces: ReplacesPlan,
    pub urgency: Urgency,
    pub invalid_urgency_hint: bool,
    pub expire: ExpirePlan,
    pub nonstandard_negative_timeout: bool,
    pub suppressed_by_dnd: bool,
    pub app_name_fallback: bool,
    pub summary_chars: usize,
    pub body_chars: usize,
    pub markup_stripped: bool,
    pub icon_present: bool,
    pub category_present: bool,
    pub resident: bool,
    pub transient: bool,
    pub persists: bool,
    pub valid_actions: usize,
    pub kept_actions: usize,
    pub dropped_actions: usize,
    pub unknown_hints: usize,
    pub duplicate_hints: usize,
    pub truncated: bool,
}

fn plan_text(raw: &str, stored_cap: usize) -> (usize, bool, bool) {
    // (chars after stripping, truncated, markup present)
    if raw.len() > MAX_NOTIFY_PLAN_TEXT_BYTES {
        // Byte-scan a bounded prefix for markup only; the
        // hostile tail is never stripped or counted whole.
        let markup = raw.as_bytes()[..MAX_NOTIFY_PLAN_TEXT_BYTES].contains(&b'<');
        return (stored_cap, true, markup);
    }
    let stripped = strip_markup(raw);
    let chars = stripped.chars().count();
    (chars.min(stored_cap), chars > stored_cap, stripped != raw)
}

/// Plan one `Notify` argument vector against the ids
/// currently live in the center. Pure and total.
pub fn plan_notify_request(
    args: &[Value],
    existing_ids: &[u32],
    do_not_disturb: bool,
    now_ms: i64,
) -> Result<NotifyPlan, NotifyPlanError> {
    if args.len() != 8 {
        return Err(NotifyPlanError::WrongArgCount { got: args.len() });
    }
    let wrong = |field: &'static str| NotifyPlanError::WrongType { field };
    let app = as_str(&args[0]).ok_or_else(|| wrong("app_name"))?;
    let replaces_id = match &args[1] {
        Value::UInt32(u) => *u,
        _ => return Err(wrong("replaces_id")),
    };
    let icon = as_str(&args[2]).ok_or_else(|| wrong("app_icon"))?;
    let summary = as_str(&args[3]).ok_or_else(|| wrong("summary"))?;
    let body = as_str(&args[4]).ok_or_else(|| wrong("body"))?;
    let action_items = match &args[5] {
        Value::Array { items, .. } => items,
        _ => return Err(wrong("actions")),
    };
    let hint_items = match &args[6] {
        Value::Array { items, .. } => items,
        _ => return Err(wrong("hints")),
    };
    let expire_timeout = match &args[7] {
        Value::Int32(i) => *i,
        _ => return Err(wrong("expire_timeout")),
    };

    let mut truncated = false;

    // Hints: first known key wins (as live); unknown keys
    // are counted, never stored.
    const KNOWN_HINTS: [&str; 7] = [
        "urgency",
        "category",
        "desktop-entry",
        "image-path",
        "resident",
        "transient",
        "action-icons",
    ];
    let mut seen_hints = [false; KNOWN_HINTS.len()];
    let (mut unknown_hints, mut duplicate_hints) = (0usize, 0usize);
    let mut urgency = Urgency::Normal;
    let mut invalid_urgency_hint = false;
    let (mut resident, mut transient) = (false, false);
    let mut category_present = false;
    let mut image_path_present = false;
    truncated |= hint_items.len() > MAX_NOTIFY_PLAN_HINTS;
    for item in hint_items.iter().take(MAX_NOTIFY_PLAN_HINTS) {
        let Value::DictEntry(k, val) = item else {
            return Err(wrong("hints"));
        };
        let key = as_str(k).ok_or_else(|| wrong("hints"))?;
        let value = match &**val {
            Value::Variant { value, .. } => &**value,
            other => other,
        };
        let Some(idx) = KNOWN_HINTS.iter().position(|h| *h == key) else {
            unknown_hints = unknown_hints.saturating_add(1);
            continue;
        };
        if seen_hints[idx] {
            duplicate_hints = duplicate_hints.saturating_add(1);
            continue;
        }
        seen_hints[idx] = true;
        match key {
            "urgency" => match value {
                Value::Byte(0) => urgency = Urgency::Low,
                Value::Byte(1) => urgency = Urgency::Normal,
                Value::Byte(2) => urgency = Urgency::Critical,
                _ => invalid_urgency_hint = true,
            },
            "category" => category_present = as_str(value).is_some_and(|s| !s.is_empty()),
            "image-path" => image_path_present = as_str(value).is_some_and(|s| !s.is_empty()),
            "resident" => resident = matches!(value, Value::Bool(true)),
            "transient" => transient = matches!(value, Value::Bool(true)),
            _ => {}
        }
    }

    // Actions: (id, label) pairs, at most 16 considered as
    // live; over-long labels drop before any stripping.
    truncated |= action_items.len() > MAX_NOTIFY_PLAN_ACTION_STRINGS;
    let scanned = action_items.len().min(MAX_NOTIFY_PLAN_ACTION_STRINGS);
    let mut dropped_actions = usize::from(scanned % 2 == 1);
    let pairs = scanned / 2;
    let considered = pairs.min(MAX_NOTIFY_PLAN_ACTION_PAIRS);
    dropped_actions = dropped_actions.saturating_add(pairs - considered);
    let mut valid_ids: Vec<&str> = Vec::new();
    let mut valid_actions = 0usize;
    for pair in 0..considered {
        let (Some(id), Some(label)) = (
            as_str(&action_items[pair * 2]),
            as_str(&action_items[pair * 2 + 1]),
        ) else {
            return Err(wrong("actions"));
        };
        let valid = label.len() <= 1_024
            && NotificationAction::new(id, &truncate_chars(&strip_markup(label), 40)).is_some();
        if valid {
            valid_actions = valid_actions.saturating_add(1);
            if valid_ids.contains(&id) {
                dropped_actions = dropped_actions.saturating_add(1);
            } else {
                valid_ids.push(id);
            }
        } else {
            dropped_actions = dropped_actions.saturating_add(1);
        }
    }
    let kept_actions = valid_ids.len().min(3);
    dropped_actions = dropped_actions.saturating_add(valid_ids.len() - kept_actions);

    truncated |= existing_ids.len() > MAX_NOTIFY_PLAN_EXISTING_IDS;
    let replaces = if replaces_id == 0 {
        ReplacesPlan::New
    } else if existing_ids
        .iter()
        .take(MAX_NOTIFY_PLAN_EXISTING_IDS)
        .any(|id| *id == replaces_id)
    {
        ReplacesPlan::ReplaceExisting { id: replaces_id }
    } else {
        ReplacesPlan::AdoptUnknownId { id: replaces_id }
    };

    let expire = match expire_timeout {
        0 => ExpirePlan::Never,
        t if t > 0 => ExpirePlan::AtMs(now_ms.saturating_add(i64::from(t))),
        _ => match urgency {
            Urgency::Low => ExpirePlan::AtMs(now_ms.saturating_add(DEFAULT_TIMEOUT_LOW_MS)),
            Urgency::Normal => ExpirePlan::AtMs(now_ms.saturating_add(DEFAULT_TIMEOUT_NORMAL_MS)),
            Urgency::Critical => ExpirePlan::Never,
        },
    };

    let (summary_chars, summary_trunc, summary_markup) = plan_text(summary, 512);
    let (body_chars, body_trunc, body_markup) = plan_text(body, 4_096);
    truncated = truncated || summary_trunc || body_trunc;

    Ok(NotifyPlan {
        replaces,
        urgency,
        invalid_urgency_hint,
        expire,
        nonstandard_negative_timeout: expire_timeout < -1,
        suppressed_by_dnd: do_not_disturb && urgency != Urgency::Critical,
        app_name_fallback: app.trim().is_empty(),
        summary_chars,
        body_chars,
        markup_stripped: summary_markup || body_markup,
        icon_present: !icon.is_empty() || image_path_present,
        category_present,
        resident,
        transient,
        persists: !transient,
        valid_actions,
        kept_actions,
        dropped_actions,
        unknown_hints,
        duplicate_hints,
        truncated,
    })
}

#[cfg(test)]
mod notify_plan_tests {
    use super::*;
    use platform::dbus::Value as V;

    fn hint(key: &str, value: V) -> (V, V) {
        (V::String(key.into()), V::variant(value).unwrap())
    }
    fn args(replaces: u32, body: &str, actions: Vec<V>, hints: Vec<(V, V)>, expire: i32) -> Vec<V> {
        vec![
            V::String("Files".into()),
            V::UInt32(replaces),
            V::String(String::new()),
            V::String("Done".into()),
            V::String(body.into()),
            V::array("s", actions),
            V::dict("s", "v", hints),
            V::Int32(expire),
        ]
    }
    fn s(v: &str) -> V {
        V::String(v.into())
    }

    #[test]
    fn benign_critical_plan_is_exact_and_text_free() {
        let plan = plan_notify_request(
            &args(
                7,
                "<b>3</b> files &amp; folders",
                vec![s("default"), s("Open"), s("dismiss"), s("Dismiss")],
                vec![
                    hint("urgency", V::Byte(2)),
                    hint("category", s("transfer.complete")),
                    hint("resident", V::Bool(true)),
                ],
                -1,
            ),
            &[7, 9],
            true,
            1_000_000,
        )
        .unwrap();
        assert_eq!(plan.replaces, ReplacesPlan::ReplaceExisting { id: 7 });
        assert_eq!(plan.urgency, Urgency::Critical);
        assert_eq!(plan.expire, ExpirePlan::Never);
        assert!(!plan.suppressed_by_dnd);
        assert_eq!(plan.summary_chars, 4);
        assert_eq!(plan.body_chars, "3 files & folders".chars().count());
        assert!(plan.markup_stripped && plan.category_present && plan.persists);
        assert_eq!(
            (plan.valid_actions, plan.kept_actions, plan.dropped_actions),
            (2, 2, 0)
        );
        assert!(!plan.truncated);
        let debug = format!("{plan:?}");
        assert!(!debug.contains("Files") && !debug.contains("transfer.complete"));
    }

    #[test]
    fn replaces_expire_and_invalid_args_match_live_semantics() {
        let plan = |replaces, expire, urgency| {
            plan_notify_request(
                &args(
                    replaces,
                    "",
                    vec![],
                    vec![hint("urgency", V::Byte(urgency))],
                    expire,
                ),
                &[5],
                false,
                i64::MAX - 10,
            )
            .unwrap()
        };
        assert_eq!(plan(0, 0, 1).replaces, ReplacesPlan::New);
        assert_eq!(
            plan(42, 0, 1).replaces,
            ReplacesPlan::AdoptUnknownId { id: 42 }
        );
        assert_eq!(plan(5, 0, 1).expire, ExpirePlan::Never);
        assert_eq!(plan(5, 60_000, 1).expire, ExpirePlan::AtMs(i64::MAX));
        assert!(plan(5, -99, 1).nonstandard_negative_timeout);
        assert_eq!(
            plan_notify_request(&[], &[], false, 0),
            Err(NotifyPlanError::WrongArgCount { got: 0 })
        );
        let mut bad = args(0, "", vec![], vec![], 0);
        bad[1] = s("7");
        assert_eq!(
            plan_notify_request(&bad, &[], false, 0),
            Err(NotifyPlanError::WrongType {
                field: "replaces_id"
            })
        );
    }

    #[test]
    fn hostile_floods_are_bounded_and_counted() {
        let body = "<b>".repeat(400_000);
        let actions: Vec<V> = (0..10_000).map(|i| s(&format!("a{i}"))).collect();
        let hints: Vec<(V, V)> = (0..10_000)
            .map(|i| hint(&format!("x-hint-{i}"), V::Bool(true)))
            .collect();
        let existing: Vec<u32> = (0..100_000).collect();
        let plan = plan_notify_request(
            &args(999_999, &body, actions, hints, -1),
            &existing,
            true,
            0,
        )
        .unwrap();
        assert!(plan.truncated && plan.markup_stripped);
        assert_eq!(plan.body_chars, 4_096);
        assert_eq!(plan.unknown_hints, MAX_NOTIFY_PLAN_HINTS);
        assert!(plan.dropped_actions >= 48 && plan.suppressed_by_dnd);
        assert_eq!(plan.replaces, ReplacesPlan::AdoptUnknownId { id: 999_999 });
    }

    #[test]
    fn duplicate_and_invalid_hints_and_actions_are_counted() {
        let plan = plan_notify_request(
            &args(
                0,
                "",
                vec![
                    s("open"),
                    s("Open"),
                    s("open"),
                    s("Again"),
                    s("bad id!"),
                    s("No"),
                    s("x"),
                ],
                vec![
                    hint("urgency", V::Byte(9)),
                    hint("urgency", V::Byte(2)),
                    hint("transient", V::Bool(true)),
                ],
                5_000,
            ),
            &[],
            false,
            100,
        )
        .unwrap();
        assert_eq!(plan.urgency, Urgency::Normal);
        assert!(plan.invalid_urgency_hint && plan.transient && !plan.persists);
        assert_eq!(plan.duplicate_hints, 1);
        assert_eq!(
            (plan.valid_actions, plan.kept_actions, plan.dropped_actions),
            (2, 1, 3)
        );
        assert_eq!(plan.expire, ExpirePlan::AtMs(5_100));
    }
}

// ------------------------------------------------------------ notification queue digest

/// Scan bound for the queue digest: the live center caps
/// far below this, so anything past it is a forged or
/// restored-flood slice and is truncated, not walked.
pub const MAX_QUEUE_DIGEST_ITEMS: usize = 4_096;
/// A live notification expiring within this window is
/// reported as expiring soon.
pub const QUEUE_EXPIRING_SOON_MS: i64 = 60_000;

/// The one-line state of the queue, worst first: a
/// critical unread outranks an expired-pending tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueHeadline {
    Empty,
    AllRead,
    Unread,
    CriticalUnread,
    ExpiredPending,
}

/// Read-only counts digest of the notification queue for
/// a status line or tray badge. No app, title, body,
/// category, icon, or sender text is read, let alone
/// echoed; action lists are judged by length only, so a
/// forged item cannot make the digest walk its strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotificationQueueDigest {
    pub scanned: usize,
    pub truncated: bool,
    pub unread: usize,
    pub critical_unread: usize,
    /// Past `expires_at_ms` but still present: the next
    /// tick owes their expiry.
    pub expired_pending: usize,
    pub expiring_soon: usize,
    pub never_expires: usize,
    pub resident: usize,
    pub transient: usize,
    pub with_actions: usize,
    /// Items carrying more actions than the center keeps.
    pub over_action_cap: usize,
    pub duplicate_ids: usize,
    /// Unread non-critical items Do Not Disturb is hiding.
    pub suppressed_by_dnd: usize,
    pub next_expiry_in_ms: Option<i64>,
    pub oldest_unread_age_secs: Option<i64>,
    pub headline: QueueHeadline,
}

/// Digest `items` (newest first, as the center holds
/// them) at `now_ms` / `now_unix`. Pure and total.
pub fn plan_notification_queue(
    items: &[Notification],
    now_ms: i64,
    now_unix: i64,
    do_not_disturb: bool,
) -> NotificationQueueDigest {
    let truncated = items.len() > MAX_QUEUE_DIGEST_ITEMS;
    let scanned_items = &items[..items.len().min(MAX_QUEUE_DIGEST_ITEMS)];

    let (mut unread, mut critical_unread) = (0usize, 0usize);
    let (mut expired_pending, mut expiring_soon, mut never_expires) = (0usize, 0usize, 0usize);
    let (mut resident, mut transient) = (0usize, 0usize);
    let (mut with_actions, mut over_action_cap, mut suppressed_by_dnd) = (0usize, 0usize, 0usize);
    let mut next_expiry_in_ms: Option<i64> = None;
    let mut oldest_unread_age_secs: Option<i64> = None;
    let mut ids: Vec<u64> = Vec::with_capacity(scanned_items.len());

    for item in scanned_items {
        ids.push(item.id);
        if !item.read {
            unread = unread.saturating_add(1);
            if item.urgency == Urgency::Critical {
                critical_unread = critical_unread.saturating_add(1);
            } else if do_not_disturb {
                suppressed_by_dnd = suppressed_by_dnd.saturating_add(1);
            }
            // A future created time is clock skew: age
            // clamps to zero, never negative or inflated.
            let age = now_unix.saturating_sub(item.created_unix).max(0);
            oldest_unread_age_secs = Some(match oldest_unread_age_secs {
                Some(cur) => cur.max(age),
                None => age,
            });
        }
        match item.expires_at_ms {
            None => never_expires = never_expires.saturating_add(1),
            Some(at) if at <= now_ms => {
                expired_pending = expired_pending.saturating_add(1);
            }
            Some(at) => {
                let in_ms = at.saturating_sub(now_ms);
                if in_ms <= QUEUE_EXPIRING_SOON_MS {
                    expiring_soon = expiring_soon.saturating_add(1);
                }
                next_expiry_in_ms = Some(match next_expiry_in_ms {
                    Some(cur) => cur.min(in_ms),
                    None => in_ms,
                });
            }
        }
        if item.resident {
            resident = resident.saturating_add(1);
        }
        if item.transient {
            transient = transient.saturating_add(1);
        }
        if !item.actions.is_empty() {
            with_actions = with_actions.saturating_add(1);
        }
        if item.actions.len() > 3 {
            over_action_cap = over_action_cap.saturating_add(1);
        }
    }

    ids.sort_unstable();
    let unique_ids = ids
        .iter()
        .zip(ids.iter().skip(1))
        .filter(|(a, b)| a != b)
        .count()
        + usize::from(!ids.is_empty());
    let duplicate_ids = scanned_items.len().saturating_sub(unique_ids);

    let headline = if scanned_items.is_empty() {
        QueueHeadline::Empty
    } else if critical_unread > 0 {
        QueueHeadline::CriticalUnread
    } else if expired_pending > 0 {
        QueueHeadline::ExpiredPending
    } else if unread > 0 {
        QueueHeadline::Unread
    } else {
        QueueHeadline::AllRead
    };

    NotificationQueueDigest {
        scanned: scanned_items.len(),
        truncated,
        unread,
        critical_unread,
        expired_pending,
        expiring_soon,
        never_expires,
        resident,
        transient,
        with_actions,
        over_action_cap,
        duplicate_ids,
        suppressed_by_dnd,
        next_expiry_in_ms,
        oldest_unread_age_secs,
        headline,
    }
}

impl NotificationQueueDigest {
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(2);
        lines.push(format!(
            "notifications: {:?}, {} unread ({} critical), {} expired pending, {} expiring soon",
            self.headline,
            self.unread,
            self.critical_unread,
            self.expired_pending,
            self.expiring_soon
        ));
        if let Some(in_ms) = self.next_expiry_in_ms {
            lines.push(format!("next expiry in {}ms", in_ms));
        }
        lines
    }
}

#[cfg(test)]
mod queue_digest_tests {
    use super::*;

    fn item(id: u64, urgency: Urgency, read: bool, created: i64) -> Notification {
        let mut n = Notification::new(id, "app", "hidden-title", "hidden-body", urgency, created);
        n.read = read;
        n
    }

    #[test]
    fn queue_digest_counts_without_echoing_text() {
        let mut critical = item(1, Urgency::Critical, false, 900);
        critical.expires_at_ms = Some(1_030_000);
        critical.resident = true;
        let mut expired = item(2, Urgency::Normal, false, 800);
        expired.expires_at_ms = Some(999_000);
        expired.transient = true;
        let read = item(3, Urgency::Low, true, 700);
        let d = plan_notification_queue(&[critical, expired, read], 1_000_000, 1_000, true);
        assert_eq!(d.headline, QueueHeadline::CriticalUnread);
        assert_eq!(
            (d.unread, d.critical_unread, d.suppressed_by_dnd),
            (2, 1, 1)
        );
        assert_eq!(
            (d.expired_pending, d.expiring_soon, d.never_expires),
            (1, 1, 1)
        );
        assert_eq!(d.next_expiry_in_ms, Some(30_000));
        assert_eq!(d.oldest_unread_age_secs, Some(200));
        let joined = d.summary_lines().join("\n");
        assert!(!joined.contains("hidden-title") && !joined.contains("hidden-body"));
    }

    #[test]
    fn empty_and_all_read_headlines() {
        let empty = plan_notification_queue(&[], 0, 0, false);
        assert_eq!(empty.headline, QueueHeadline::Empty);
        assert_eq!(empty.next_expiry_in_ms, None);
        let read = item(1, Urgency::Normal, true, 10);
        let d = plan_notification_queue(&[read], 0, 20, false);
        assert_eq!(d.headline, QueueHeadline::AllRead);
        assert_eq!(d.oldest_unread_age_secs, None);
    }

    #[test]
    fn forged_flood_is_truncated_and_duplicates_counted() {
        let items: Vec<Notification> = (0..10_000)
            .map(|_| item(7, Urgency::Normal, false, i64::MAX))
            .collect();
        let d = plan_notification_queue(&items, 1_000, 1_000, false);
        assert!(d.truncated);
        assert_eq!(d.scanned, MAX_QUEUE_DIGEST_ITEMS);
        assert_eq!(d.duplicate_ids, MAX_QUEUE_DIGEST_ITEMS - 1);
        // Future created times clamp to age zero.
        assert_eq!(d.oldest_unread_age_secs, Some(0));
    }
}
