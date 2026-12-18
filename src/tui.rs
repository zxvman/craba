use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};

use crate::control::Snapshot;
use crate::events::EventRecord;

pub static TUI_ON: AtomicBool = AtomicBool::new(false);

pub fn globally_active() -> bool {
    TUI_ON.load(Ordering::Relaxed)
}

const RESET: &str = "\x1b[0m";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TuiAction {
    None,
    Quit,
    Refresh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Traffic,
    Rules,
    Events,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Id,
    Hits,
    Bytes,
    Last,
}

impl SortKey {
    fn next(self) -> Self {
        match self {
            SortKey::Id => SortKey::Hits,
            SortKey::Hits => SortKey::Bytes,
            SortKey::Bytes => SortKey::Last,
            SortKey::Last => SortKey::Id,
        }
    }
    fn label(self) -> &'static str {
        match self {
            SortKey::Id => "ID",
            SortKey::Hits => "HITS",
            SortKey::Bytes => "BYTES",
            SortKey::Last => "LAST",
        }
    }
}

#[derive(Clone)]
struct Palette {
    cyan: String,
    green: String,
    red: String,
    amber: String,
    purple: String,
    gray: String,
    selection: String,
    footer: String,
}

impl Palette {
    fn new() -> Self {
        let color = std::env::var_os("NO_COLOR").is_none();
        if color {
            Self {
                cyan: "\x1b[38;5;73m".into(),
                green: "\x1b[38;5;114m".into(),
                red: "\x1b[38;5;167m".into(),
                amber: "\x1b[38;5;179m".into(),
                purple: "\x1b[38;5;139m".into(),
                gray: "\x1b[38;5;244m".into(),
                selection: "\x1b[48;5;237m".into(),
                footer: "\x1b[48;5;24m\x1b[38;5;255m".into(),
            }
        } else {
            Self {
                cyan: String::new(),
                green: String::new(),
                red: String::new(),
                amber: String::new(),
                purple: String::new(),
                gray: String::new(),
                selection: "\x1b[7m".into(),
                footer: "\x1b[7m".into(),
            }
        }
    }

    fn action(&self, action: &str) -> &str {
        match action.to_ascii_lowercase().as_str() {
            "accept" | "allow" => &self.green,
            "drop" | "deny" | "reject" => &self.red,
            "limit" => &self.amber,
            "mark" => &self.purple,
            "dnat" | "snat" | "masquerade" | "redirect" => &self.cyan,
            _ => "",
        }
    }
}

#[derive(Clone, Copy)]
struct Sym {
    bullet: &'static str,
    arrow: &'static str,
    ellipsis: &'static str,
    full: &'static str,
    empty: &'static str,
    down: &'static str,
}

impl Sym {
    fn new() -> Self {
        let locale = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LC_CTYPE"))
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let utf8 = if locale.is_empty() {
            true
        } else {
            locale.contains("utf-8") || locale.contains("utf8")
        };
        if utf8 {
            Self {
                bullet: "●",
                arrow: "→",
                ellipsis: "…",
                full: "█",
                empty: "░",
                down: "▼",
            }
        } else {
            Self {
                bullet: "*",
                arrow: "->",
                ellipsis: "...",
                full: "#",
                empty: ".",
                down: "v",
            }
        }
    }
}

pub struct Terminal {
    saved: Option<libc::termios>,
    active: bool,
}

impl Terminal {
    pub fn enter() -> Result<Self> {
        if unsafe { libc::isatty(0) } != 1 || unsafe { libc::isatty(1) } != 1 {
            return Ok(Self {
                saved: None,
                active: false,
            });
        }
        let mut term = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(0, &mut term) } != 0 {
            bail!("tcgetattr");
        }
        let saved = term;
        term.c_lflag &= !(libc::ICANON | libc::ECHO);
        term.c_cc[libc::VMIN] = 0;
        term.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &term) } != 0 {
            bail!("tcsetattr");
        }
        let mut out = io::stdout();
        out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
        out.flush()?;
        TUI_ON.store(true, Ordering::Release);
        Ok(Self {
            saved: Some(saved),
            active: true,
        })
    }

    pub fn active(&self) -> bool {
        self.active
    }

    pub fn read_keys(&mut self) -> Vec<u8> {
        if !self.active {
            return Vec::new();
        }
        let mut buf = [0u8; 64];
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return Vec::new();
        }
        buf[..n as usize].to_vec()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut out = io::stdout();
        let _ = out.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
        if let Some(saved) = self.saved {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &saved);
            }
        }
        TUI_ON.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
struct RuleRow {
    id: u32,
    iface: String,
    tag: String,
    action: String,
    hits: u64,
    bytes: u64,
    last_ns: u64,
}

#[derive(Clone)]
struct EventRow {
    ts_ns: u64,
    action: String,
    rule: u32,
    proto: String,
    flow: String,
    iface: String,
    tag: String,
    dir: String,
    pkt_len: u32,
}

#[derive(Clone)]
struct TrafficRow {
    name: String,
    addr: String,
    pkts: [u64; 2],
    bytes: [u64; 2],
    bps: [f64; 2],
    pps: [f64; 2],
}

pub struct TuiApp {
    snap: Snapshot,
    events: VecDeque<EventRecord>,
    focus: Focus,
    sort: SortKey,
    filters: [String; 3],
    filter_edit: bool,
    detail: bool,
    help: bool,
    paused: bool,
    force_refresh: bool,
    sel: [usize; 3],
    offset: [usize; 3],
    visible: [usize; 3],
    rule_key: Option<(String, u32)>,
    event_key: Option<(u64, String, u32)>,
    traffic_key: Option<String>,
    prev_hook: HashMap<String, [(u64, u64); 2]>,
    prev_ns: u64,
    rates: HashMap<String, [[f64; 2]; 2]>,
    frame: Vec<String>,
    last_size: (usize, usize),
    pal: Palette,
    sym: Sym,
}

impl TuiApp {
    pub fn new() -> Self {
        Self {
            snap: Snapshot::default(),
            events: VecDeque::new(),
            focus: Focus::Rules,
            sort: SortKey::Id,
            filters: [String::new(), String::new(), String::new()],
            filter_edit: false,
            detail: false,
            help: false,
            paused: false,
            force_refresh: false,
            sel: [0; 3],
            offset: [0; 3],
            visible: [10; 3],
            rule_key: None,
            event_key: None,
            traffic_key: None,
            prev_hook: HashMap::new(),
            prev_ns: 0,
            rates: HashMap::new(),
            frame: Vec::new(),
            last_size: (0, 0),
            pal: Palette::new(),
            sym: Sym::new(),
        }
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    fn focus_idx(&self) -> usize {
        match self.focus {
            Focus::Traffic => 0,
            Focus::Rules => 1,
            Focus::Events => 2,
        }
    }

    fn build_traffic_rows(&self) -> Vec<TrafficRow> {
        let filter = self.filters[0].to_ascii_lowercase();
        let mut rows = Vec::new();
        for iface in &self.snap.ifaces {
            let addr = iface.addr.clone();
            if !filter.is_empty()
                && !iface.name.to_ascii_lowercase().contains(&filter)
                && !addr.to_ascii_lowercase().contains(&filter)
            {
                continue;
            }
            let r = self
                .rates
                .get(&iface.name)
                .copied()
                .unwrap_or([[0.0; 2]; 2]);
            rows.push(TrafficRow {
                name: iface.name.clone(),
                addr,
                pkts: [iface.hook[0].0, iface.hook[1].0],
                bytes: [iface.hook[0].1, iface.hook[1].1],
                bps: [r[0][0], r[1][0]],
                pps: [r[0][1], r[1][1]],
            });
        }
        rows
    }

    fn build_rule_rows(&self) -> Vec<RuleRow> {
        let filter = self.filters[1].to_ascii_lowercase();
        let mut rows = Vec::new();
        for iface in &self.snap.ifaces {
            for r in &iface.rules {
                let hay = format!("{} {} {} {}", iface.name, r.rule, r.tag, r.action)
                    .to_ascii_lowercase();
                if !filter.is_empty() && !hay.contains(&filter) {
                    continue;
                }
                rows.push(RuleRow {
                    id: r.rule,
                    iface: iface.name.clone(),
                    tag: r.tag.clone(),
                    action: r.action.clone(),
                    hits: r.hits,
                    bytes: r.bytes,
                    last_ns: r.last_ns,
                });
            }
        }
        match self.sort {
            SortKey::Id => rows.sort_by(|a, b| a.id.cmp(&b.id).then(a.iface.cmp(&b.iface))),
            SortKey::Hits => rows.sort_by(|a, b| b.hits.cmp(&a.hits).then(a.id.cmp(&b.id))),
            SortKey::Bytes => rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.id.cmp(&b.id))),
            SortKey::Last => rows.sort_by(|a, b| b.last_ns.cmp(&a.last_ns).then(a.id.cmp(&b.id))),
        }
        rows
    }

    fn build_event_rows(&self) -> Vec<EventRow> {
        let filter = self.filters[2].to_ascii_lowercase();
        let mut rows = Vec::new();
        for ev in self.events.iter().rev() {
            let flow = format!(
                "{}:{}{}{}:{}",
                ev.saddr, ev.sport, self.sym.arrow, ev.daddr, ev.dport
            );
            let hay = format!(
                "{} {} {} {} {} {} {}",
                ev.iface, ev.rule, ev.tag, ev.action, ev.dir, ev.proto, flow
            )
            .to_ascii_lowercase();
            if !filter.is_empty() && !hay.contains(&filter) {
                continue;
            }
            rows.push(EventRow {
                ts_ns: ev.ts_ns,
                action: ev.action.clone(),
                rule: ev.rule,
                proto: ev.proto.clone(),
                flow,
                iface: ev.iface.clone(),
                tag: ev.tag.clone(),
                dir: ev.dir.clone(),
                pkt_len: ev.pkt_len,
            });
        }
        rows
    }

    fn update_rates(&mut self, now_ns: u64) {
        if self.paused {
            return;
        }
        if self.prev_ns == 0 {
            self.prev_hook = self
                .snap
                .ifaces
                .iter()
                .map(|i| (i.name.clone(), i.hook))
                .collect();
            self.prev_ns = now_ns;
            self.rates.clear();
            for iface in &self.snap.ifaces {
                self.rates.insert(iface.name.clone(), [[0.0; 2]; 2]);
            }
            return;
        }
        let dt = now_ns.saturating_sub(self.prev_ns) as f64 / 1e9;
        self.rates.clear();
        for iface in &self.snap.ifaces {
            let prev = self
                .prev_hook
                .get(&iface.name)
                .copied()
                .unwrap_or([(0, 0); 2]);
            let mut r = [[0.0f64; 2]; 2];
            for idx in 0..2 {
                if dt > 0.0 {
                    let dp = iface.hook[idx].0.saturating_sub(prev[idx].0) as f64 / dt;
                    let db = iface.hook[idx].1.saturating_sub(prev[idx].1) as f64 / dt;
                    r[idx] = [db, dp];
                }
            }
            self.rates.insert(iface.name.clone(), r);
        }
        self.prev_hook = self
            .snap
            .ifaces
            .iter()
            .map(|i| (i.name.clone(), i.hook))
            .collect();
        self.prev_ns = now_ns;
    }

    fn move_selection(&mut self, delta: isize) {
        let idx = self.focus_idx();
        let len = match self.focus {
            Focus::Traffic => self.build_traffic_rows().len(),
            Focus::Rules => self.build_rule_rows().len(),
            Focus::Events => self.build_event_rows().len(),
        };
        if len == 0 {
            self.sel[idx] = 0;
            return;
        }
        let cur = self.sel[idx] as isize;
        let next = (cur + delta).clamp(0, len as isize - 1) as usize;
        self.sel[idx] = next;
        match self.focus {
            Focus::Traffic => {
                let rows = self.build_traffic_rows();
                self.traffic_key = rows.get(next).map(|r| r.name.clone());
            }
            Focus::Rules => {
                let rows = self.build_rule_rows();
                self.rule_key = rows.get(next).map(|r| (r.iface.clone(), r.id));
            }
            Focus::Events => {
                let rows = self.build_event_rows();
                self.event_key = rows.get(next).map(|r| (r.ts_ns, r.iface.clone(), r.rule));
            }
        }
    }

    fn select_edge(&mut self, end: bool) {
        let idx = self.focus_idx();
        let len = match self.focus {
            Focus::Traffic => self.build_traffic_rows().len(),
            Focus::Rules => self.build_rule_rows().len(),
            Focus::Events => self.build_event_rows().len(),
        };
        if len == 0 {
            return;
        }
        let target = if end { len - 1 } else { 0 };
        self.sel[idx] = target;
        match self.focus {
            Focus::Traffic => {
                let rows = self.build_traffic_rows();
                self.traffic_key = rows.get(target).map(|r| r.name.clone());
            }
            Focus::Rules => {
                let rows = self.build_rule_rows();
                self.rule_key = rows.get(target).map(|r| (r.iface.clone(), r.id));
            }
            Focus::Events => {
                let rows = self.build_event_rows();
                self.event_key = rows.get(target).map(|r| (r.ts_ns, r.iface.clone(), r.rule));
            }
        }
    }

    fn set_focus(&mut self, focus: Focus) {
        self.focus = focus;
        self.detail = false;
        self.filter_edit = false;
    }

    pub fn handle_keys(&mut self, keys: &[u8]) -> TuiAction {
        let mut action = TuiAction::None;
        let mut i = 0;
        while i < keys.len() {
            let b = keys[i];
            if self.help {
                match b {
                    b'?' | 0x1b | b'\r' | b'\n' => {
                        self.help = false;
                        i += 1;
                    }
                    b'q' | b'Q' => return TuiAction::Quit,
                    _ => i += 1,
                }
                continue;
            }
            if b == 0x1b {
                if i + 1 < keys.len() && keys[i + 1] == b'[' {
                    let mut j = i + 2;
                    while j < keys.len() && !(keys[j] >= 0x40 && keys[j] <= 0x7e) {
                        j += 1;
                    }
                    if j >= keys.len() {
                        break;
                    }
                    let params = &keys[i + 2..j];
                    let finalb = keys[j];
                    match (params, finalb) {
                        ([], b'A') => self.move_selection(-1),
                        ([], b'B') => self.move_selection(1),
                        (b"5", b'~') => {
                            let step = self.visible[self.focus_idx()].max(1) as isize;
                            self.move_selection(-step)
                        }
                        (b"6", b'~') => {
                            let step = self.visible[self.focus_idx()].max(1) as isize;
                            self.move_selection(step)
                        }
                        (b"H", b'~') | (b"1", b'~') | ([], b'H') => self.select_edge(false),
                        (b"F", b'~') | (b"4", b'~') | ([], b'F') => self.select_edge(true),
                        _ => {}
                    }
                    i = j + 1;
                    continue;
                } else {
                    if self.filter_edit {
                        self.filter_edit = false;
                        self.filters[self.focus_idx()].clear();
                    } else if self.detail {
                        self.detail = false;
                    } else if !self.filters[self.focus_idx()].is_empty() {
                        self.filters[self.focus_idx()].clear();
                    }
                    i += 1;
                    continue;
                }
            }
            if self.filter_edit {
                match b {
                    b'\r' | b'\n' => self.filter_edit = false,
                    0x7f | 0x08 => {
                        let idx = self.focus_idx();
                        self.filters[idx].pop();
                    }
                    0x20..=0x7e => {
                        let idx = self.focus_idx();
                        self.filters[idx].push(b as char);
                    }
                    _ => {}
                }
                i += 1;
                continue;
            }
            match b {
                b'q' | b'Q' => return TuiAction::Quit,
                b'k' => self.move_selection(-1),
                b'j' => self.move_selection(1),
                b'\t' => {
                    let next = match self.focus {
                        Focus::Traffic => Focus::Rules,
                        Focus::Rules => Focus::Events,
                        Focus::Events => Focus::Traffic,
                    };
                    self.set_focus(next);
                }
                b'1' => self.set_focus(Focus::Traffic),
                b'2' => self.set_focus(Focus::Rules),
                b'3' => self.set_focus(Focus::Events),
                b'\r' | b'\n' => {
                    let len = match self.focus {
                        Focus::Traffic => self.build_traffic_rows().len(),
                        Focus::Rules => self.build_rule_rows().len(),
                        Focus::Events => self.build_event_rows().len(),
                    };
                    if len > 0 {
                        self.detail = !self.detail;
                    }
                }
                b'/' => {
                    self.filter_edit = true;
                    self.detail = false;
                }
                b's' | b'S' => {
                    if self.focus == Focus::Rules {
                        self.sort = self.sort.next();
                    }
                }
                b'p' | b'P' => {
                    self.paused = !self.paused;
                    if !self.paused {
                        self.prev_ns = 0;
                        self.prev_hook.clear();
                    }
                }
                b'r' | b'R' => {
                    self.force_refresh = true;
                    action = TuiAction::Refresh;
                }
                b'?' => self.help = true,
                _ => {}
            }
            i += 1;
        }
        action
    }

    pub fn render(
        &mut self,
        out: &mut impl Write,
        snap: &Snapshot,
        events: &VecDeque<EventRecord>,
        now_ns: u64,
        uptime_ns: u64,
    ) -> io::Result<()> {
        if !self.paused || self.force_refresh {
            self.snap = snap.clone();
            self.events = events.clone();
            self.force_refresh = false;
        }
        self.update_rates(now_ns);
        let rows = self.layout_rows(out, now_ns, uptime_ns);
        let (w, h) = term_size();
        if (w, h) != self.last_size || self.frame.len() != h {
            self.frame = vec![String::new(); h];
            self.last_size = (w, h);
            out.write_all(b"\x1b[2J")?;
        }
        let mut buf = String::new();
        for (row, line) in rows.iter().enumerate() {
            if self.frame.get(row).map(|s| s.as_str()) != Some(line.as_str()) {
                buf.push_str(&format!("\x1b[{};1H\x1b[2K{}", row + 1, line));
            }
        }
        if !buf.is_empty() {
            out.write_all(buf.as_bytes())?;
            out.flush()?;
        }
        self.frame = rows;
        Ok(())
    }

    fn layout_rows(&mut self, _out: &mut impl Write, now_ns: u64, uptime_ns: u64) -> Vec<String> {
        let (tw, th) = term_size();
        let content_w = tw.saturating_sub(4).min(136).max(20);
        let margin = tw.saturating_sub(content_w) / 2;
        let single = th < 22;
        let mut lines: Vec<Option<String>> = vec![None; th];
        let pal = self.pal.clone();
        let _sym = self.sym;

        // status line
        lines[0] = Some(LineBuilder::status(self, content_w, margin, uptime_ns));

        let footer_style = pal.footer.as_str();
        let footer_row = th - 1;
        let footer = self.footer_text(content_w);
        let mut fb = LineBuilder::new();
        fb.push(&footer);
        lines[footer_row] = Some(fb.finish(content_w, margin, Some(footer_style)));

        if self.help {
            let body = if th > 2 { th - 3 } else { 0 };
            let help_lines = help_text();
            for k in 0..body {
                let row = 2 + k;
                if row >= footer_row {
                    break;
                }
                let mut lb = LineBuilder::new();
                if let Some(text) = help_lines.get(k) {
                    if k == 0 {
                        lb.styled(&pal.cyan, text);
                    } else {
                        lb.push(text);
                    }
                }
                lines[row] = Some(lb.finish(content_w, margin, None));
            }
            return finish_lines(lines, tw);
        }

        let traffic_rows = self.build_traffic_rows();
        let rule_rows = self.build_rule_rows();
        let event_rows = self.build_event_rows();
        let n_ifaces = traffic_rows.len();
        let detail_rows = if self.detail { 2 } else { 0 };

        if single {
            let body_top = 2usize;
            let body = footer_row.saturating_sub(body_top);
            let focused = self.focus_idx();
            for idx in 0..3 {
                self.visible[idx] = if idx == focused { body } else { 0 };
            }
            self.clamp_view(&traffic_rows, &rule_rows, &event_rows);
            match self.focus {
                Focus::Traffic => {
                    self.render_traffic(
                        &mut lines,
                        body_top,
                        body,
                        content_w,
                        margin,
                        &traffic_rows,
                    );
                }
                Focus::Rules => {
                    self.render_rules(
                        &mut lines, body_top, body, content_w, margin, &rule_rows, now_ns,
                    );
                }
                Focus::Events => {
                    self.render_events(
                        &mut lines,
                        body_top,
                        body,
                        content_w,
                        margin,
                        &event_rows,
                        now_ns,
                    );
                }
            }
        } else {
            let mut row = 2usize;
            // Traffic block
            let max_traffic = n_ifaces.clamp(1, 4);
            let fixed = 2 + 1 + 3 + 2 + max_traffic + detail_rows;
            let mut avail = th.saturating_sub(fixed + 1);
            if avail < 4 {
                avail = 0;
            }
            let rules_vis = ((avail as f64) * 0.60).round() as usize;
            let events_vis = avail.saturating_sub(rules_vis);
            let traffic_vis = max_traffic;
            self.visible = [traffic_vis, rules_vis.max(1), events_vis.max(1)];
            self.clamp_view(&traffic_rows, &rule_rows, &event_rows);

            self.render_traffic(
                &mut lines,
                row,
                traffic_vis,
                content_w,
                margin,
                &traffic_rows,
            );
            row += traffic_vis;
            row += 1; // blank handled by None
            self.render_rules(
                &mut lines, row, rules_vis, content_w, margin, &rule_rows, now_ns,
            );
            row += rules_vis;
            row += 1;
            self.render_events(
                &mut lines,
                row,
                events_vis,
                content_w,
                margin,
                &event_rows,
                now_ns,
            );
            row += events_vis;
            if self.detail {
                for k in 0..2 {
                    if row + k >= footer_row {
                        break;
                    }
                    let mut lb = LineBuilder::new();
                    if k == 0 {
                        lb.styled(&pal.cyan, "DETAIL");
                    } else if let Some(text) =
                        self.detail_text(&traffic_rows, &rule_rows, &event_rows, now_ns)
                    {
                        lb.push(&text);
                    }
                    lines[row + k] = Some(lb.finish(content_w, margin, None));
                }
            }
        }
        finish_lines(lines, tw)
    }

    fn clamp_view(&mut self, traffic: &[TrafficRow], rules: &[RuleRow], events: &[EventRow]) {
        if self.focus == Focus::Rules {
            self.rule_key = self.sync_rule_sel(rules);
        } else if let Some((iface, id)) = self.rule_key.clone() {
            if let Some(pos) = rules.iter().position(|r| r.iface == iface && r.id == id) {
                self.sel[1] = pos;
            }
        }
        if self.focus == Focus::Traffic {
            self.traffic_key = self.sync_traffic_sel(traffic);
        } else if let Some(name) = self.traffic_key.clone() {
            if let Some(pos) = traffic.iter().position(|r| r.name == name) {
                self.sel[0] = pos;
            }
        }
        if self.focus == Focus::Events {
            self.event_key = self.sync_event_sel(events);
        } else if let Some(key) = self.event_key.clone() {
            if let Some(pos) = events
                .iter()
                .position(|r| (r.ts_ns, r.iface.clone(), r.rule) == key)
            {
                self.sel[2] = pos;
            }
        }
        for idx in 0..3 {
            let len = match idx {
                0 => traffic.len(),
                1 => rules.len(),
                _ => events.len(),
            };
            if len == 0 {
                self.sel[idx] = 0;
                self.offset[idx] = 0;
            } else {
                self.sel[idx] = self.sel[idx].min(len - 1);
                let vis = self.visible[idx].max(1);
                if self.sel[idx] < self.offset[idx] {
                    self.offset[idx] = self.sel[idx];
                }
                if self.sel[idx] >= self.offset[idx] + vis {
                    self.offset[idx] = self.sel[idx] + 1 - vis;
                }
                let max_off = len.saturating_sub(vis);
                self.offset[idx] = self.offset[idx].min(max_off);
            }
        }
    }

    fn sync_rule_sel(&mut self, rows: &[RuleRow]) -> Option<(String, u32)> {
        if rows.is_empty() {
            return None;
        }
        if let Some(key) = &self.rule_key {
            if let Some(pos) = rows
                .iter()
                .position(|r| (&r.iface, r.id) == (&key.0, key.1))
            {
                self.sel[1] = pos;
                return Some(key.clone());
            }
        }
        self.sel[1] = self.sel[1].min(rows.len() - 1);
        rows.get(self.sel[1]).map(|r| (r.iface.clone(), r.id))
    }

    fn sync_event_sel(&mut self, rows: &[EventRow]) -> Option<(u64, String, u32)> {
        if rows.is_empty() {
            return None;
        }
        if self.sel[2] == 0 {
            return rows.first().map(|r| (r.ts_ns, r.iface.clone(), r.rule));
        }
        if let Some(key) = &self.event_key {
            if let Some(pos) = rows
                .iter()
                .position(|r| (r.ts_ns, r.iface.clone(), r.rule) == *key)
            {
                self.sel[2] = pos;
                return Some(key.clone());
            }
        }
        self.sel[2] = self.sel[2].min(rows.len() - 1);
        rows.get(self.sel[2])
            .map(|r| (r.ts_ns, r.iface.clone(), r.rule))
    }

    fn sync_traffic_sel(&mut self, rows: &[TrafficRow]) -> Option<String> {
        if rows.is_empty() {
            return None;
        }
        if let Some(key) = &self.traffic_key {
            if let Some(pos) = rows.iter().position(|r| &r.name == key) {
                self.sel[0] = pos;
                return Some(key.clone());
            }
        }
        self.sel[0] = self.sel[0].min(rows.len() - 1);
        rows.get(self.sel[0]).map(|r| r.name.clone())
    }

    fn render_traffic(
        &self,
        lines: &mut [Option<String>],
        top: usize,
        rows_avail: usize,
        content_w: usize,
        margin: usize,
        rows: &[TrafficRow],
    ) {
        let pal = &self.pal;
        let sym = &self.sym;
        let focused = self.focus == Focus::Traffic;
        let title = if focused {
            format!(
                " TRAFFIC  {}",
                fmt_range(self.offset[0], rows.len(), rows_avail)
            )
        } else {
            " TRAFFIC".to_string()
        };
        let mut tb = LineBuilder::new();
        if focused {
            tb.styled(&pal.cyan, &title);
        } else {
            tb.styled(&pal.gray, &title);
        }
        lines[top] = Some(tb.finish(content_w, margin, None));
        let wide = content_w >= 96;
        let bar_w = if content_w >= 120 {
            10
        } else if content_w >= 96 {
            8
        } else {
            5
        };
        for k in 0..rows_avail {
            let idx = self.offset[0] + k;
            let Some(r) = rows.get(idx) else {
                break;
            };
            let mut lb = LineBuilder::new();
            let selected = focused && idx == self.sel[0];
            let name = clip(&r.name, 12, sym.ellipsis);
            lb.push(&format!(" {:<12} ", name));
            if wide {
                let addr = clip(&r.addr, 16, sym.ellipsis);
                lb.styled(&pal.gray, &format!("{:<16} ", addr));
            }
            let out_meter = meter(r.bps[0], bar_w, sym);
            let in_meter = meter(r.bps[1], bar_w, sym);
            lb.push(" OUT ");
            lb.styled(&pal.cyan, &out_meter);
            lb.push(&format!(" {:>11}  IN ", fmt_rate(r.bps[0])));
            lb.styled(&pal.green, &in_meter);
            lb.push(&format!(" {:>11}", fmt_rate(r.bps[1])));
            let sel = if selected {
                Some(pal.selection.as_str())
            } else {
                None
            };
            lines[top + 1 + k] = Some(lb.finish(content_w, margin, sel));
        }
    }

    fn render_rules(
        &self,
        lines: &mut [Option<String>],
        top: usize,
        rows_avail: usize,
        content_w: usize,
        margin: usize,
        rows: &[RuleRow],
        now_ns: u64,
    ) {
        let pal = &self.pal;
        let focused = self.focus == Focus::Rules;
        let range = fmt_range(self.offset[1], rows.len(), rows_avail);
        let sort_label = format!("SORT {} {}", self.sort.label(), self.sym.down);
        let compact = content_w < 96;
        let title = format!(" RULES  {range}");
        let mut tb = LineBuilder::new();
        if focused {
            tb.styled(&pal.cyan, &title);
        } else {
            tb.styled(&pal.gray, &title);
        }
        let used = tb.w;
        let right = format!("{sort_label} ");
        let gap = content_w.saturating_sub(used + right.chars().count());
        if gap > 0 {
            tb.push(&" ".repeat(gap));
            tb.styled(&pal.gray, &right);
        }
        lines[top] = Some(tb.finish(content_w, margin, None));
        let mut hb = LineBuilder::new();
        if compact {
            hb.styled(&pal.gray, " ");
            hb.push(&format!(
                "{:<7} {:<11} {:>12} {:<10}",
                "ID", "ACTION", "HITS", "LAST HIT"
            ));
        } else {
            hb.styled(&pal.gray, " ");
            hb.push(&format!(
                "{:<7} {:<13} {:<11} {:<18} {:>12} {:>12} {:<10}",
                "ID", "IFACE", "ACTION", "TAG", "HITS", "BYTES", "LAST HIT"
            ));
        }
        lines[top + 1] = Some(hb.finish(content_w, margin, None));
        let row_top = top + 2;
        let max_rows = rows_avail.saturating_sub(2);
        for k in 0..max_rows {
            let idx = self.offset[1] + k;
            let Some(r) = rows.get(idx) else {
                break;
            };
            let selected = focused && idx == self.sel[1];
            let last = if r.last_ns == 0 {
                "-".to_string()
            } else {
                format!("{:.1}s", now_ns.saturating_sub(r.last_ns) as f64 / 1e9)
            };
            let tag = if r.tag.is_empty() { "-" } else { &r.tag };
            let act = r.action.to_ascii_uppercase();
            let mut lb = LineBuilder::new();
            lb.push(" ");
            if compact {
                lb.push(&format!("{:<7} ", r.id));
                lb.styled(&pal.action(&r.action), &format!("{:<11} ", act));
                lb.push(&format!("{:>12} ", fmt_u64(r.hits)));
                lb.push(&format!("{:<10}", last));
            } else {
                lb.push(&format!(
                    "{:<7} {:<13} ",
                    r.id,
                    clip(&r.iface, 12, &self.sym.ellipsis)
                ));
                lb.styled(&pal.action(&r.action), &format!("{:<11} ", act));
                lb.push(&format!(
                    "{:<18} {:>12} {:>12} {:<10}",
                    clip(tag, 17, &self.sym.ellipsis),
                    fmt_u64(r.hits),
                    fmt_bytes(r.bytes),
                    last
                ));
            }
            let sel = if selected {
                Some(pal.selection.as_str())
            } else {
                None
            };
            lines[row_top + k] = Some(lb.finish(content_w, margin, sel));
        }
    }

    fn render_events(
        &self,
        lines: &mut [Option<String>],
        top: usize,
        rows_avail: usize,
        content_w: usize,
        margin: usize,
        rows: &[EventRow],
        now_ns: u64,
    ) {
        let pal = &self.pal;
        let focused = self.focus == Focus::Events;
        let range = fmt_range(self.offset[2], rows.len(), rows_avail);
        let title = format!(" EVENTS  {range}");
        let mut tb = LineBuilder::new();
        if focused {
            tb.styled(&pal.cyan, &title);
        } else {
            tb.styled(&pal.gray, &title);
        }
        lines[top] = Some(tb.finish(content_w, margin, None));
        let mut hb = LineBuilder::new();
        let compact = content_w < 96;
        if compact {
            hb.styled(&pal.gray, " ");
            hb.push(&format!(
                "{:<7} {:<9} {:<6} {}",
                "AGE", "ACTION", "RULE", "FLOW"
            ));
        } else {
            hb.styled(&pal.gray, " ");
            hb.push(&format!(
                "{:<7} {:<9} {:<6} {:<6} {:<42} {:<12}",
                "AGE", "ACTION", "RULE", "PROTO", "FLOW", "IFACE"
            ));
        }
        lines[top + 1] = Some(hb.finish(content_w, margin, None));
        let row_top = top + 2;
        let max_rows = rows_avail.saturating_sub(2);
        for k in 0..max_rows {
            let idx = self.offset[2] + k;
            let Some(r) = rows.get(idx) else {
                break;
            };
            let selected = focused && idx == self.sel[2];
            let age = format!("{:.1}s", now_ns.saturating_sub(r.ts_ns) as f64 / 1e9);
            let act = r.action.to_ascii_uppercase();
            let mut lb = LineBuilder::new();
            lb.push(" ");
            if compact {
                lb.push(&format!("{:<7} ", age));
                lb.styled(&pal.action(&r.action), &format!("{:<9} ", act));
                lb.push(&format!("{:<6} ", r.rule));
                let avail = content_w.saturating_sub(lb.w);
                lb.push(&clip(&r.flow, avail, &self.sym.ellipsis));
            } else {
                lb.push(&format!("{:<7} ", age));
                lb.styled(&pal.action(&r.action), &format!("{:<9} ", act));
                lb.push(&format!(
                    "{:<6} {:<6} ",
                    r.rule,
                    clip(&r.proto, 5, &self.sym.ellipsis)
                ));
                let flow_w = 42usize.min(content_w.saturating_sub(lb.w + 12));
                lb.push(&format!(
                    "{:<width$} {:<12}",
                    clip(&r.flow, flow_w, &self.sym.ellipsis),
                    clip(&r.iface, 11, &self.sym.ellipsis),
                    width = flow_w
                ));
            }
            let sel = if selected {
                Some(pal.selection.as_str())
            } else {
                None
            };
            lines[row_top + k] = Some(lb.finish(content_w, margin, sel));
        }
    }

    fn detail_text(
        &self,
        traffic: &[TrafficRow],
        rules: &[RuleRow],
        events: &[EventRow],
        now_ns: u64,
    ) -> Option<String> {
        match self.focus {
            Focus::Traffic => {
                let r = traffic.get(self.sel[0])?;
                Some(format!(
                    "IFACE {} ADDR {} OUT {} pps {} ({} pkts, {}) IN {} pps {} ({} pkts, {})",
                    r.name,
                    r.addr,
                    fmt_rate(r.bps[0]),
                    r.pps[0],
                    r.pkts[0],
                    fmt_bytes(r.bytes[0]),
                    fmt_rate(r.bps[1]),
                    r.pps[1],
                    r.pkts[1],
                    fmt_bytes(r.bytes[1])
                ))
            }
            Focus::Rules => {
                let r = rules.get(self.sel[1])?;
                Some(format!(
                    "RULE {} IFACE {} ACTION {} TAG {} HITS {} BYTES {} LAST {}",
                    r.id,
                    r.iface,
                    r.action.to_ascii_uppercase(),
                    if r.tag.is_empty() { "-" } else { &r.tag },
                    r.hits,
                    fmt_bytes(r.bytes),
                    if r.last_ns == 0 {
                        "-".into()
                    } else {
                        format!("{:.1}s ago", now_ns.saturating_sub(r.last_ns) as f64 / 1e9)
                    }
                ))
            }
            Focus::Events => {
                let r = events.get(self.sel[2])?;
                Some(format!(
                    "EVENT {} ACTION {} RULE {} TAG {} PROTO {} FLOW {} IFACE {} LEN {} DIR {}",
                    if r.ts_ns == 0 {
                        "-".into()
                    } else {
                        format!("{:.1}s ago", now_ns.saturating_sub(r.ts_ns) as f64 / 1e9)
                    },
                    r.action.to_ascii_uppercase(),
                    r.rule,
                    if r.tag.is_empty() { "-" } else { &r.tag },
                    r.proto,
                    r.flow,
                    r.iface,
                    r.pkt_len,
                    r.dir
                ))
            }
        }
    }

    fn footer_text(&self, width: usize) -> String {
        if self.filter_edit {
            let f = &self.filters[self.focus_idx()];
            let label = format!(
                " FILTER: {}_   Enter Apply   Esc Clear   Backspace Delete ",
                f
            );
            return clip(&label, width, &self.sym.ellipsis);
        }
        if self.help {
            return clip(" ?/Esc Close Help   q Quit ", width, &self.sym.ellipsis);
        }
        let text = if width >= 110 {
            " 1 Traffic  2 Rules  3 Events | Up/Down Move  PgUp/PgDn Page  Enter Detail  / Filter  s Sort  p Pause  r Refresh  ? Help  q Quit"
        } else {
            " 1/2/3 Focus  Up/Down Move  Enter  / Filter  s Sort  p Pause  r  ?  q"
        };
        clip(text, width, &self.sym.ellipsis)
    }
}

impl LineBuilder {
    fn status(app: &TuiApp, width: usize, margin: usize, uptime_ns: u64) -> String {
        let pal = &app.pal;
        let sym = &app.sym;
        let rules_count: usize = app.snap.ifaces.iter().map(|i| i.rules.len()).sum();
        let status = if app.paused { "PAUSED" } else { "RUNNING" };
        let style = if app.paused { &pal.amber } else { &pal.green };
        let left_plain = format!(
            " craba {}  {} {}  {}",
            env!("CARGO_PKG_VERSION"),
            sym.bullet,
            status,
            fmt_uptime(uptime_ns)
        );
        let right_plain = format!(
            "{} ifaces   {} rules   {} events ",
            app.snap.ifaces.len(),
            rules_count,
            app.events.len()
        );
        let left_w = left_plain.chars().count();
        let right_w = right_plain.chars().count();
        let mut lb = LineBuilder::new();
        lb.push(&format!(" craba {}  ", env!("CARGO_PKG_VERSION")));
        lb.styled(style, &format!("{} {}", sym.bullet, status));
        lb.push(&format!("  {}", fmt_uptime(uptime_ns)));
        if left_w + right_w + 2 <= width {
            let gap = width.saturating_sub(left_w + right_w);
            lb.push(&" ".repeat(gap));
            lb.push(&right_plain);
        }
        lb.finish(width, margin, None)
    }
}

struct LineBuilder {
    s: String,
    w: usize,
}

impl LineBuilder {
    fn new() -> Self {
        Self {
            s: String::new(),
            w: 0,
        }
    }

    fn push(&mut self, text: &str) {
        self.s.push_str(text);
        self.w += text.chars().count();
    }

    fn styled(&mut self, style: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        if style.is_empty() {
            self.s.push_str(text);
        } else {
            self.s.push_str(style);
            self.s.push_str(text);
            self.s.push_str(RESET);
        }
        self.w += text.chars().count();
    }

    fn finish(mut self, width: usize, margin: usize, selection: Option<&str>) -> String {
        if self.w > width {
            self.s = truncate_ansi(&self.s, width);
            self.w = width;
        }
        if self.w < width {
            self.s.push_str(&" ".repeat(width - self.w));
        }
        let content = if let Some(sel) = selection {
            paint_selection(&self.s, sel)
        } else {
            self.s
        };
        format!("{}{}", " ".repeat(margin), content)
    }
}

fn paint_selection(s: &str, sel: &str) -> String {
    let mut out = String::from(sel);
    let mut rest = s;
    while let Some(pos) = rest.find(RESET) {
        out.push_str(&rest[..pos]);
        out.push_str(RESET);
        out.push_str(sel);
        rest = &rest[pos + RESET.len()..];
    }
    out.push_str(rest);
    out.push_str(RESET);
    out
}

fn truncate_ansi(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut w = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            if chars.peek() == Some(&'[') {
                while let Some(nc) = chars.next() {
                    out.push(nc);
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if w >= max {
            break;
        }
        out.push(c);
        w += 1;
    }
    out.push_str(RESET);
    out
}

fn clip(text: &str, width: usize, ell: &str) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_string();
    }
    let ell_n = ell.chars().count();
    if width <= ell_n {
        return text.chars().take(width).collect();
    }
    let take = width - ell_n;
    let mut out: String = text.chars().take(take).collect();
    out.push_str(ell);
    out
}

fn meter(bps: f64, width: usize, sym: &Sym) -> String {
    let frac = if bps <= 0.0 {
        0.0
    } else {
        (bps.max(1.0).log10() / 9.0).clamp(0.0, 1.0)
    };
    let fill = (frac * width as f64).round() as usize;
    let mut out = String::new();
    for i in 0..width {
        out.push_str(if i < fill { sym.full } else { sym.empty });
    }
    out
}

fn fmt_range(offset: usize, total: usize, visible: usize) -> String {
    if total == 0 {
        return "0/0".into();
    }
    let end = (offset + visible).min(total);
    format!("{}-{}/{}", offset + 1, end, total)
}

fn fmt_u64(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out.chars().rev().collect()
}

fn help_text() -> Vec<&'static str> {
    vec![
        "craba TUI help",
        "",
        "  Up/Down, j/k     Move selection",
        "  PgUp/PgDn        Page selection",
        "  Home/End         First / last item",
        "  Tab, 1/2/3       Focus Traffic / Rules / Events",
        "  Enter            Toggle detail",
        "  /                Filter current panel",
        "  Esc              Clear filter / close detail",
        "  s                Cycle Rules sort (ID, HITS, BYTES, LAST)",
        "  p                Pause / resume data",
        "  r                Refresh snapshot now",
        "  ?                Toggle this help",
        "  q                Quit",
    ]
}

fn finish_lines(lines: Vec<Option<String>>, term_width: usize) -> Vec<String> {
    lines
        .into_iter()
        .map(|l| {
            let s = l.unwrap_or_default();
            if s.is_empty() {
                String::new()
            } else {
                let _ = term_width;
                s
            }
        })
        .collect()
}

fn term_size() -> (usize, usize) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col as usize, ws.ws_row as usize)
    } else {
        (80, 24)
    }
}

fn fmt_uptime(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h:02}h {m:02}m")
    } else if h > 0 {
        format!("{h}h {m:02}m {s:02}s")
    } else {
        format!("{m}m {s:02}s")
    }
}

fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
    let mut value = bytes_per_sec;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

pub fn connect_socket(path: &std::path::Path, line: &str) -> Result<String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let mut stream =
        UnixStream::connect(path).with_context(|| format!("connect {}", path.display()))?;
    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\n")?;
    let mut out = String::new();
    stream
        .read_to_string(&mut out)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(out.trim().to_string())
}
