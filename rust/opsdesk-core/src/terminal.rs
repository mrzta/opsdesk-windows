use std::os::raw::{c_char, c_int};
use std::ptr;

use crate::{input_text, return_text};

const DEFAULT_COLOR: u32 = 0xFF000000;
const PALETTE: [u32; 16] = [
    0x1E293B, 0xF87171, 0x4ADE80, 0xFACC15, 0x60A5FA, 0xC084FC, 0x22D3EE, 0xE6EDF3, 0x64748B,
    0xFCA5A5, 0x86EFAC, 0xFDE047, 0x93C5FD, 0xD8B4FE, 0x67E8F9, 0xFFFFFF,
];

#[derive(Clone, Copy)]
struct Cell {
    ch: char,
    fg: u32,
    bg: u32,
    bold: bool,
    inverse: bool,
}

impl Cell {
    fn empty() -> Self {
        Self {
            ch: ' ',
            fg: DEFAULT_COLOR,
            bg: DEFAULT_COLOR,
            bold: false,
            inverse: false,
        }
    }
    fn blank(fg: u32, bg: u32) -> Self {
        Self {
            ch: ' ',
            fg,
            bg,
            bold: false,
            inverse: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    Escape,
    Csi,
    Osc,
    OscEscape,
    Charset,
    Dcs,
    DcsEscape,
}

pub struct TerminalBuffer {
    cols: usize,
    rows: usize,
    screen: Vec<Vec<Cell>>,
    saved: Option<Vec<Vec<Cell>>>,
    scrollback: Vec<Vec<Cell>>,
    row: usize,
    col: usize,
    wrap: bool,
    saved_row: usize,
    saved_col: usize,
    alt_row: usize,
    alt_col: usize,
    alt: bool,
    scroll_top: usize,
    scroll_bottom: usize,
    fg: u32,
    bg: u32,
    bold: bool,
    inverse: bool,
    state: State,
    csi: String,
    osc: String,
    reply: String,
    app_cursor: bool,
    bracketed: bool,
    cursor_visible: bool,
    auto_wrap: bool,
    g0_graphics: bool,
    g1_graphics: bool,
    shift_out: bool,
    charset_target: char,
    last: char,
    title: String,
}

impl TerminalBuffer {
    pub fn new(cols: i32, rows: i32) -> Self {
        let cols = cols.clamp(10, 400) as usize;
        let rows = rows.clamp(4, 200) as usize;
        Self {
            cols,
            rows,
            screen: vec![vec![Cell::empty(); cols]; rows],
            saved: None,
            scrollback: Vec::new(),
            row: 0,
            col: 0,
            wrap: false,
            saved_row: 0,
            saved_col: 0,
            alt_row: 0,
            alt_col: 0,
            alt: false,
            scroll_top: 0,
            scroll_bottom: rows - 1,
            fg: DEFAULT_COLOR,
            bg: DEFAULT_COLOR,
            bold: false,
            inverse: false,
            state: State::Normal,
            csi: String::new(),
            osc: String::new(),
            reply: String::new(),
            app_cursor: false,
            bracketed: false,
            cursor_visible: true,
            auto_wrap: true,
            g0_graphics: false,
            g1_graphics: false,
            shift_out: false,
            charset_target: '(',
            last: ' ',
            title: String::new(),
        }
    }

    fn fill(&mut self, cell: Cell) {
        for row in &mut self.screen {
            row.fill(cell);
        }
    }

    pub fn resize(&mut self, cols: i32, rows: i32) {
        let cols = cols.clamp(10, 400) as usize;
        let rows = rows.clamp(4, 200) as usize;
        if cols == self.cols && rows == self.rows {
            return;
        }
        let mut next = vec![vec![Cell::empty(); cols]; rows];
        let copy_rows = self.rows.min(rows);
        let copy_cols = self.cols.min(cols);
        let offset = if self.rows > rows {
            (self.rows - rows).min(self.row.saturating_sub(rows.saturating_sub(1)))
        } else {
            0
        };
        for r in 0..copy_rows {
            for c in 0..copy_cols {
                if offset + r < self.rows {
                    next[r][c] = self.screen[offset + r][c];
                }
            }
        }
        self.screen = next;
        self.cols = cols;
        self.rows = rows;
        self.row = self.row.saturating_sub(offset).min(rows - 1);
        self.col = self.col.min(cols - 1);
        self.scroll_top = 0;
        self.scroll_bottom = rows - 1;
        self.wrap = false;
    }

    pub fn clear(&mut self) {
        self.fill(Cell::empty());
        self.scrollback.clear();
        self.row = 0;
        self.col = 0;
        self.wrap = false;
    }

    pub fn feed(&mut self, text: &str) -> (Option<String>, Option<String>) {
        let mut title = None;
        for ch in text.chars() {
            match self.state {
                State::Normal => self.normal(ch),
                State::Escape => self.escape(ch),
                State::Charset => {
                    if self.charset_target == '(' {
                        self.g0_graphics = ch == '0';
                    } else if self.charset_target == ')' {
                        self.g1_graphics = ch == '0';
                    }
                    self.state = State::Normal;
                }
                State::Csi => {
                    if ('@'..='~').contains(&ch) {
                        let raw = std::mem::take(&mut self.csi);
                        self.execute_csi(ch, &raw);
                        self.state = State::Normal;
                    } else if ch == '\x1b' {
                        self.csi.clear();
                        self.state = State::Escape;
                    } else if self.csi.len() < 128 {
                        self.csi.push(ch);
                    }
                }
                State::Osc => {
                    if ch == '\x07' {
                        if let Some(value) = self.finish_osc() {
                            self.title = value.clone();
                            title = Some(value);
                        }
                        self.osc.clear();
                        self.state = State::Normal;
                    } else if ch == '\x1b' {
                        self.state = State::OscEscape;
                    } else if self.osc.chars().count() < 512 {
                        self.osc.push(ch);
                    }
                }
                State::OscEscape => {
                    if ch == '\\' {
                        if let Some(value) = self.finish_osc() {
                            self.title = value.clone();
                            title = Some(value);
                        }
                        self.osc.clear();
                        self.state = State::Normal;
                    } else {
                        self.osc.clear();
                        self.state = State::Escape;
                        self.escape(ch);
                    }
                }
                State::Dcs => {
                    if ch == '\x1b' {
                        self.state = State::DcsEscape;
                    } else if ch == '\x07' {
                        self.state = State::Normal;
                    }
                }
                State::DcsEscape => {
                    if ch == '\\' {
                        self.state = State::Normal;
                    } else {
                        self.state = State::Escape;
                        self.escape(ch);
                    }
                }
            }
        }
        let reply = if self.reply.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.reply))
        };
        (reply, title)
    }

    fn finish_osc(&self) -> Option<String> {
        let semi = self.osc.find(';')?;
        let code = &self.osc[..semi];
        if code != "0" && code != "2" {
            return None;
        }
        Some(
            self.osc[semi + 1..]
                .chars()
                .take(256)
                .filter(|c| !c.is_control())
                .collect(),
        )
    }

    fn normal(&mut self, ch: char) {
        match ch {
            '\x1b' => {
                self.state = State::Escape;
                self.csi.clear();
            }
            '\r' => {
                self.col = 0;
                self.wrap = false;
            }
            '\n' | '\x0b' | '\x0c' => {
                self.line_feed();
                self.wrap = false;
            }
            '\x08' => {
                if self.wrap {
                    self.wrap = false;
                } else if self.col > 0 {
                    self.col -= 1;
                }
            }
            '\t' => {
                self.wrap = false;
                self.col = (((self.col / 8) + 1) * 8).min(self.cols - 1);
            }
            '\x0e' => self.shift_out = true,
            '\x0f' => self.shift_out = false,
            '\x07' | '\0' => {}
            _ if !ch.is_control() => {
                if self.wrap {
                    self.col = 0;
                    self.line_feed();
                    self.wrap = false;
                }
                self.put_char(ch);
            }
            _ => {}
        }
    }

    fn put_char(&mut self, ch: char) {
        let mut ch = ch;
        let graphics = if self.shift_out {
            self.g1_graphics
        } else {
            self.g0_graphics
        };
        if graphics {
            ch = map_graphics(ch);
        }
        self.last = ch;
        self.screen[self.row][self.col] = Cell {
            ch,
            fg: self.fg,
            bg: self.bg,
            bold: self.bold,
            inverse: self.inverse,
        };
        if self.col >= self.cols - 1 {
            if self.auto_wrap {
                self.wrap = true;
            }
        } else {
            self.col += 1;
        }
    }

    fn escape(&mut self, ch: char) {
        match ch {
            '[' => {
                self.csi.clear();
                self.state = State::Csi;
            }
            ']' => {
                self.osc.clear();
                self.state = State::Osc;
            }
            '(' | ')' => {
                self.charset_target = ch;
                self.state = State::Charset;
            }
            '*' | '+' | '#' => {
                self.charset_target = ch;
                self.state = State::Charset;
            }
            'P' | '^' | '_' | 'X' => self.state = State::Dcs,
            '7' => {
                self.saved_row = self.row;
                self.saved_col = self.col;
                self.state = State::Normal;
            }
            '8' => {
                self.row = self.saved_row.min(self.rows - 1);
                self.col = self.saved_col.min(self.cols - 1);
                self.wrap = false;
                self.state = State::Normal;
            }
            'D' => {
                self.line_feed();
                self.state = State::Normal;
            }
            'E' => {
                self.col = 0;
                self.line_feed();
                self.wrap = false;
                self.state = State::Normal;
            }
            'M' => {
                self.reverse_index();
                self.state = State::Normal;
            }
            'c' => {
                self.reset();
                self.state = State::Normal;
            }
            _ => self.state = State::Normal,
        }
    }

    fn execute_csi(&mut self, final_char: char, raw: &str) {
        let lead = raw
            .chars()
            .next()
            .filter(|c| matches!(c, '?' | '>' | '=' | '<' | '!'));
        let cleaned = if lead.is_some() { &raw[1..] } else { raw };
        if cleaned.chars().any(|c| (' '..='/').contains(&c)) {
            return;
        }
        let mut params = parse_params(cleaned);
        if final_char == 'm' && cleaned.contains(':') {
            params = normalize_colon_sgr(cleaned);
        }
        if lead == Some('?') {
            if matches!(final_char, 'h' | 'l') {
                let enable = final_char == 'h';
                for code in params {
                    self.private_mode(code, enable);
                }
            }
            return;
        }
        if let Some(ch) = lead {
            if ch == '>' && final_char == 'c' {
                self.reply.push_str("\x1b[>0;276;0c");
            }
            return;
        }
        let p0 = |def: usize, p: &[usize]| {
            if p.first().copied().unwrap_or(0) > 0 {
                p[0]
            } else {
                def
            }
        };
        let p1 = |def: usize, p: &[usize]| {
            if p.get(1).copied().unwrap_or(0) > 0 {
                p[1]
            } else {
                def
            }
        };
        match final_char {
            'A' => {
                self.row = self.row.saturating_sub(p0(1, &params));
                self.wrap = false;
            }
            'B' => {
                self.row = (self.row + p0(1, &params)).min(self.rows - 1);
                self.wrap = false;
            }
            'C' => {
                self.col = (self.col + p0(1, &params)).min(self.cols - 1);
                self.wrap = false;
            }
            'D' => {
                self.col = self.col.saturating_sub(p0(1, &params));
                self.wrap = false;
            }
            'E' => {
                self.row = (self.row + p0(1, &params)).min(self.rows - 1);
                self.col = 0;
                self.wrap = false;
            }
            'F' => {
                self.row = self.row.saturating_sub(p0(1, &params));
                self.col = 0;
                self.wrap = false;
            }
            'G' => {
                self.col = p0(1, &params).saturating_sub(1).min(self.cols - 1);
                self.wrap = false;
            }
            'd' => {
                self.row = p0(1, &params).saturating_sub(1).min(self.rows - 1);
                self.wrap = false;
            }
            'H' | 'f' => {
                self.row = p0(1, &params).saturating_sub(1).min(self.rows - 1);
                self.col = p1(1, &params).saturating_sub(1).min(self.cols - 1);
                self.wrap = false;
            }
            'J' => self.erase_display(params.first().copied().unwrap_or(0)),
            'K' => self.erase_line(params.first().copied().unwrap_or(0)),
            'L' => self.insert_lines(p0(1, &params)),
            'M' => self.delete_lines(p0(1, &params)),
            'P' => self.delete_chars(p0(1, &params)),
            '@' => self.insert_chars(p0(1, &params)),
            'X' => {
                let n = p0(1, &params).min(self.cols - self.col);
                let blank = Cell::blank(self.fg, self.bg);
                for c in self.col..self.col + n {
                    self.screen[self.row][c] = blank;
                }
            }
            'S' => self.scroll_up(
                self.scroll_top,
                self.scroll_bottom,
                p0(1, &params),
                !self.alt && self.scroll_top == 0,
            ),
            'T' => self.scroll_down(self.scroll_top, self.scroll_bottom, p0(1, &params)),
            'r' => {
                let top = p0(1, &params).saturating_sub(1).min(self.rows - 1);
                let bottom = p1(self.rows, &params).saturating_sub(1).min(self.rows - 1);
                if top < bottom {
                    self.scroll_top = top;
                    self.scroll_bottom = bottom;
                } else {
                    self.scroll_top = 0;
                    self.scroll_bottom = self.rows - 1;
                }
                self.row = 0;
                self.col = 0;
                self.wrap = false;
            }
            's' => {
                self.saved_row = self.row;
                self.saved_col = self.col;
            }
            'u' => {
                self.row = self.saved_row.min(self.rows - 1);
                self.col = self.saved_col.min(self.cols - 1);
                self.wrap = false;
            }
            'm' => self.sgr(&params),
            'c' => {
                if params.is_empty() || params[0] == 0 {
                    self.reply.push_str("\x1b[?1;2c");
                }
            }
            'n' => {
                if params.first().copied() == Some(5) {
                    self.reply.push_str("\x1b[0n");
                } else if params.first().copied() == Some(6) {
                    self.reply
                        .push_str(&format!("\x1b[{};{}R", self.row + 1, self.col + 1));
                }
            }
            'b' => {
                for _ in 0..p0(1, &params).min(4096) {
                    if self.wrap {
                        if !self.auto_wrap {
                            break;
                        }
                        self.col = 0;
                        self.line_feed();
                        self.wrap = false;
                    }
                    let last = self.last;
                    self.put_char(last);
                }
            }
            _ => {}
        }
    }

    fn private_mode(&mut self, code: usize, enable: bool) {
        match code {
            1049 | 47 | 1047 => self.switch_alt(enable),
            1 => self.app_cursor = enable,
            7 => {
                self.auto_wrap = enable;
                if !enable {
                    self.wrap = false;
                }
            }
            25 => self.cursor_visible = enable,
            2004 => self.bracketed = enable,
            1048 => {
                if enable {
                    self.saved_row = self.row;
                    self.saved_col = self.col;
                } else {
                    self.row = self.saved_row.min(self.rows - 1);
                    self.col = self.saved_col.min(self.cols - 1);
                    self.wrap = false;
                }
            }
            _ => {}
        }
    }

    fn sgr(&mut self, params: &[usize]) {
        let mut i = 0;
        if params.is_empty() {
            self.reset_attributes();
            return;
        }
        while i < params.len() {
            match params[i] {
                0 => self.reset_attributes(),
                1 => self.bold = true,
                7 => self.inverse = true,
                22 => self.bold = false,
                27 => self.inverse = false,
                30..=37 => self.fg = PALETTE[params[i] - 30],
                39 => self.fg = DEFAULT_COLOR,
                40..=47 => self.bg = PALETTE[params[i] - 40],
                49 => self.bg = DEFAULT_COLOR,
                90..=97 => self.fg = PALETTE[8 + params[i] - 90],
                100..=107 => self.bg = PALETTE[8 + params[i] - 100],
                38 | 48 => {
                    let is_fg = params[i] == 38;
                    if i + 2 < params.len() && params[i + 1] == 5 {
                        let col = palette256(params[i + 2]);
                        if is_fg {
                            self.fg = col;
                        } else {
                            self.bg = col;
                        }
                        i += 2;
                    } else if i + 4 < params.len() && params[i + 1] == 2 {
                        let r = params[i + 2].min(255) as u32;
                        let g = params[i + 3].min(255) as u32;
                        let b = params[i + 4].min(255) as u32;
                        let col = (r << 16) | (g << 8) | b;
                        if is_fg {
                            self.fg = col;
                        } else {
                            self.bg = col;
                        }
                        i += 4;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn reset_attributes(&mut self) {
        self.fg = DEFAULT_COLOR;
        self.bg = DEFAULT_COLOR;
        self.bold = false;
        self.inverse = false;
    }
    fn reset(&mut self) {
        self.alt = false;
        self.saved = None;
        self.scroll_top = 0;
        self.scroll_bottom = self.rows - 1;
        self.row = 0;
        self.col = 0;
        self.wrap = false;
        self.app_cursor = false;
        self.bracketed = false;
        self.cursor_visible = true;
        self.auto_wrap = true;
        self.g0_graphics = false;
        self.g1_graphics = false;
        self.shift_out = false;
        self.reset_attributes();
        self.fill(Cell::empty());
    }

    fn switch_alt(&mut self, enable: bool) {
        if enable == self.alt {
            return;
        }
        if enable {
            self.saved = Some(self.screen.clone());
            self.alt_row = self.row;
            self.alt_col = self.col;
            self.fill(Cell::empty());
            self.row = 0;
            self.col = 0;
            self.scroll_top = 0;
            self.scroll_bottom = self.rows - 1;
            self.wrap = false;
            self.alt = true;
        } else if let Some(saved) = self.saved.take() {
            self.fill(Cell::empty());
            let rmax = self.rows.min(saved.len());
            let cmax = saved.first().map_or(0, |row| self.cols.min(row.len()));
            for r in 0..rmax {
                for c in 0..cmax {
                    self.screen[r][c] = saved[r][c];
                }
            }
            self.row = self.alt_row.min(self.rows - 1);
            self.col = self.alt_col.min(self.cols - 1);
            self.scroll_top = 0;
            self.scroll_bottom = self.rows - 1;
            self.wrap = false;
            self.alt = false;
        }
    }

    fn line_feed(&mut self) {
        if self.row == self.scroll_bottom {
            self.scroll_up(
                self.scroll_top,
                self.scroll_bottom,
                1,
                !self.alt && self.scroll_top == 0 && self.scroll_bottom == self.rows - 1,
            );
        } else if self.row < self.rows - 1 {
            self.row += 1;
        }
    }

    fn reverse_index(&mut self) {
        if self.row == self.scroll_top {
            self.scroll_down(self.scroll_top, self.scroll_bottom, 1);
        } else if self.row > 0 {
            self.row -= 1;
        }
    }

    fn scroll_up(&mut self, top: usize, bottom: usize, lines: usize, record: bool) {
        let count = lines.clamp(1, bottom - top + 1);
        if record {
            for r in 0..count {
                if top + r < self.rows {
                    self.scrollback.push(self.screen[top + r].clone());
                    if self.scrollback.len() > 2000 {
                        self.scrollback.remove(0);
                    }
                }
            }
        }
        for r in top..bottom {
            if r + count <= bottom {
                let source = self.screen[r + count].clone();
                self.screen[r] = source;
            }
        }
        let blank = Cell::blank(self.fg, self.bg);
        for r in (bottom + 1).saturating_sub(count)..=bottom {
            if r < self.rows {
                self.screen[r].fill(blank);
            }
        }
    }

    fn scroll_down(&mut self, top: usize, bottom: usize, lines: usize) {
        let count = lines.clamp(1, bottom - top + 1);
        for r in (top + count..=bottom).rev() {
            let source = self.screen[r - count].clone();
            self.screen[r] = source;
        }
        let blank = Cell::blank(self.fg, self.bg);
        for r in top..(top + count).min(bottom + 1) {
            self.screen[r].fill(blank);
        }
    }

    fn erase_display(&mut self, mode: usize) {
        let blank = Cell::blank(self.fg, self.bg);
        if mode == 2 || mode == 3 {
            self.fill(blank);
            if mode == 3 {
                self.scrollback.clear();
            }
            return;
        }
        if mode == 0 {
            for c in self.col..self.cols {
                self.screen[self.row][c] = blank;
            }
            for r in self.row + 1..self.rows {
                self.screen[r].fill(blank);
            }
        } else if mode == 1 {
            for r in 0..self.row {
                self.screen[r].fill(blank);
            }
            for c in 0..=self.col {
                self.screen[self.row][c] = blank;
            }
        }
    }

    fn erase_line(&mut self, mode: usize) {
        let blank = Cell::blank(self.fg, self.bg);
        match mode {
            0 => {
                for c in self.col..self.cols {
                    self.screen[self.row][c] = blank;
                }
            }
            1 => {
                for c in 0..=self.col {
                    self.screen[self.row][c] = blank;
                }
            }
            2 => self.screen[self.row].fill(blank),
            _ => {}
        }
    }

    fn insert_lines(&mut self, count: usize) {
        if self.row >= self.scroll_top && self.row <= self.scroll_bottom {
            self.scroll_down(self.row, self.scroll_bottom, count);
        }
    }
    fn delete_lines(&mut self, count: usize) {
        if self.row >= self.scroll_top && self.row <= self.scroll_bottom {
            self.scroll_up(self.row, self.scroll_bottom, count, false);
        }
    }
    fn insert_chars(&mut self, count: usize) {
        let n = count.clamp(1, self.cols - self.col);
        for c in ((self.col + n)..self.cols).rev() {
            let source = self.screen[self.row][c - n];
            self.screen[self.row][c] = source;
        }
        let blank = Cell::blank(self.fg, self.bg);
        for c in self.col..self.col + n {
            self.screen[self.row][c] = blank;
        }
    }
    fn delete_chars(&mut self, count: usize) {
        let n = count.clamp(1, self.cols - self.col);
        for c in self.col..self.cols - n {
            let source = self.screen[self.row][c + n];
            self.screen[self.row][c] = source;
        }
        let blank = Cell::blank(self.fg, self.bg);
        for c in self.cols - n..self.cols {
            self.screen[self.row][c] = blank;
        }
    }

    pub fn visible(&self) -> String {
        render_rows(&self.screen)
    }
    pub fn all(&self) -> String {
        let mut rows = Vec::new();
        rows.extend(self.scrollback.iter().cloned());
        rows.extend(self.screen.iter().cloned());
        render_rows(&rows)
    }

    pub fn spans(&self, show_cursor: bool) -> String {
        let mut out = String::from("[");
        for r in 0..self.rows {
            if r > 0 {
                out.push(',');
            }
            let last = (0..self.cols).rev().find(|&c| {
                let cell = self.screen[r][c];
                cell.ch != ' ' || cell.bg != DEFAULT_COLOR || cell.inverse
            });
            if last.is_none() {
                out.push_str("[]");
                continue;
            }
            let last = last.unwrap();
            let mut spans = Vec::new();
            let mut text = String::new();
            let mut fg = self.screen[r][0].fg;
            let mut bg = self.screen[r][0].bg;
            let mut bold = self.screen[r][0].bold;
            let mut inverse = self.screen[r][0].inverse;
            for c in 0..=last {
                let mut cell = self.screen[r][c];
                if show_cursor && self.cursor_visible && r == self.row {
                    let cur = if self.wrap { self.cols - 1 } else { self.col };
                    if c == cur {
                        cell.inverse = !cell.inverse;
                    }
                }
                if c == 0 {
                    fg = cell.fg;
                    bg = cell.bg;
                    bold = cell.bold;
                    inverse = cell.inverse;
                    text.push(cell.ch);
                } else if cell.fg == fg
                    && cell.bg == bg
                    && cell.bold == bold
                    && cell.inverse == inverse
                {
                    text.push(cell.ch);
                } else {
                    spans.push((std::mem::take(&mut text), fg, bg, bold, inverse));
                    fg = cell.fg;
                    bg = cell.bg;
                    bold = cell.bold;
                    inverse = cell.inverse;
                    text.push(cell.ch);
                }
            }
            if !text.is_empty() {
                spans.push((text, fg, bg, bold, inverse));
            }
            out.push('[');
            for (i, (text, fg, bg, bold, inverse)) in spans.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    "{{\"text\":\"{}\",\"fgRgb\":{},\"bgRgb\":{},\"bold\":{},\"inverse\":{}}}",
                    json_escape(text),
                    fg,
                    bg,
                    bold,
                    inverse
                ));
            }
            out.push(']');
        }
        out.push(']');
        out
    }

    pub fn search(&self, query: &str) -> String {
        if query.is_empty() {
            return "{\"match_count\":0,\"line_indices\":[]}".to_string();
        }
        let text = self.all();
        let needle = query.to_lowercase();
        let mut count = 0usize;
        let mut indices = Vec::new();
        for (i, line) in text.split(['\r', '\n']).enumerate() {
            let lower = line.to_lowercase();
            let mut pos = 0usize;
            let mut added = false;
            while pos <= lower.len() {
                if let Some(found) = lower[pos..].find(&needle) {
                    count += 1;
                    if !added {
                        indices.push(i);
                        added = true;
                    }
                    pos += found + needle.len().max(1);
                } else {
                    break;
                }
            }
        }
        let indices = indices
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!("{{\"match_count\":{count},\"line_indices\":[{indices}]}}")
    }

    pub fn lines(&self, query: &str, max: usize) -> String {
        let mut result = Vec::new();
        let needle = query.to_lowercase();
        for (i, line) in self.all().split(['\r', '\n']).enumerate() {
            if result.len() >= max {
                break;
            }
            if query.is_empty() {
                result.push(line.to_string());
            } else if line.to_lowercase().contains(&needle) {
                result.push(format!("{}: {}", i + 1, line));
            }
        }
        let json = result
            .iter()
            .map(|line| format!("\"{}\"", json_escape(line)))
            .collect::<Vec<_>>()
            .join(",");
        format!("[{json}]")
    }
}

fn map_graphics(ch: char) -> char {
    match ch {
        'j' => '┘',
        'k' => '┐',
        'l' => '┌',
        'm' => '└',
        'n' => '┼',
        'q' => '─',
        't' => '├',
        'u' => '┤',
        'v' => '┴',
        'w' => '┬',
        'x' => '│',
        'a' => '▒',
        '`' => '◆',
        'f' => '°',
        'g' => '±',
        'o' | 'p' | 'r' | 's' => '─',
        'y' => '≤',
        'z' => '≥',
        '{' => 'π',
        '|' => '≠',
        '}' => '£',
        '~' => '·',
        _ => ch,
    }
}

fn parse_param(value: &str) -> usize {
    value
        .parse::<i64>()
        .ok()
        .filter(|v| *v >= 0)
        .map(|v| v.min(65535) as usize)
        .unwrap_or(0)
}
fn parse_params(raw: &str) -> Vec<usize> {
    if raw.is_empty() {
        vec![0]
    } else {
        raw.split(';').map(parse_param).collect()
    }
}
fn normalize_colon_sgr(raw: &str) -> Vec<usize> {
    let mut result = Vec::new();
    for part in raw.split(';') {
        let sub = part.split(':').map(parse_param).collect::<Vec<_>>();
        if sub.len() >= 5 && matches!(sub[0], 38 | 48) && sub[1] == 2 {
            result.extend([
                sub[0],
                2,
                sub[sub.len() - 3],
                sub[sub.len() - 2],
                sub[sub.len() - 1],
            ]);
        } else if sub.len() >= 3 && matches!(sub[0], 38 | 48) && sub[1] == 5 {
            result.extend([sub[0], 5, sub[2]]);
        } else if let Some(value) = sub.first() {
            result.push(*value);
        }
    }
    result
}
fn palette256(n: usize) -> u32 {
    if n < 16 {
        return PALETTE[n];
    }
    if n < 232 {
        let v = n - 16;
        let r = (v / 36) % 6;
        let g = (v / 6) % 6;
        let b = v % 6;
        fn level(c: usize) -> u32 {
            if c == 0 { 0 } else { (55 + c * 40) as u32 }
        }
        return (level(r) << 16) | (level(g) << 8) | level(b);
    }
    if n <= 255 {
        let gray = (8 + (n - 232) * 10) as u32;
        return (gray << 16) | (gray << 8) | gray;
    }
    DEFAULT_COLOR
}

fn render_rows(rows: &[Vec<Cell>]) -> String {
    let mut out = String::new();
    for (r, row) in rows.iter().enumerate() {
        if r > 0 {
            out.push('\n');
        }
        let mut end = row.len();
        while end > 0 && row[end - 1].ch == ' ' {
            end -= 1;
        }
        for cell in &row[..end] {
            out.push(cell.ch);
        }
    }
    out.trim_end_matches(['\r', '\n']).to_string()
}

fn json_escape(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_create(cols: c_int, rows: c_int) -> *mut TerminalBuffer {
    Box::into_raw(Box::new(TerminalBuffer::new(cols, rows)))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_free(handle: *mut TerminalBuffer) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_feed(
    handle: *mut TerminalBuffer,
    input: *const c_char,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let terminal = unsafe { &mut *handle };
    let (reply, title) = terminal.feed(&text);
    let mut parts = Vec::new();
    if let Some(reply) = reply {
        parts.push(format!("\"reply\":\"{}\"", json_escape(&reply)));
    }
    if let Some(title) = title {
        parts.push(format!("\"title\":\"{}\"", json_escape(&title)));
    }
    return_text(&format!("{{{}}}", parts.join(",")))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_resize(handle: *mut TerminalBuffer, cols: c_int, rows: c_int) {
    if !handle.is_null() {
        unsafe {
            (*handle).resize(cols, rows);
        }
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_clear(handle: *mut TerminalBuffer) {
    if !handle.is_null() {
        unsafe {
            (*handle).clear();
        }
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_render_visible(handle: *mut TerminalBuffer) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    return_text(&unsafe { &*handle }.visible())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_render_all(handle: *mut TerminalBuffer) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    return_text(&unsafe { &*handle }.all())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_spans(handle: *mut TerminalBuffer, show: c_int) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    return_text(&unsafe { &*handle }.spans(show != 0))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_title(handle: *mut TerminalBuffer) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    return_text(&unsafe { &*handle }.title)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_bool(handle: *mut TerminalBuffer, mode: c_int) -> c_int {
    if handle.is_null() {
        return 0;
    }
    let terminal = unsafe { &*handle };
    match mode {
        1 => terminal.app_cursor as c_int,
        2 => terminal.bracketed as c_int,
        3 => terminal.cursor_visible as c_int,
        4 => terminal.alt as c_int,
        _ => 0,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_search(
    handle: *mut TerminalBuffer,
    query: *const c_char,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    let query = input_text(query).unwrap_or_default();
    return_text(&unsafe { &*handle }.search(&query))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_lines(
    handle: *mut TerminalBuffer,
    query: *const c_char,
    max: c_int,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    let query = input_text(query).unwrap_or_default();
    return_text(&unsafe { &*handle }.lines(&query, max.max(0) as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_encode_key(key: c_int, application: c_int) -> *mut c_char {
    let cursor = if application != 0 { "\x1bO" } else { "\x1b[" };
    let seq = match key {
        5 => Some(format!("{cursor}A")),
        6 => Some(format!("{cursor}B")),
        7 => Some(format!("{cursor}D")),
        8 => Some(format!("{cursor}C")),
        9 => Some(format!("{cursor}H")),
        10 => Some(format!("{cursor}F")),
        3 => Some("\x1b[3~".to_string()),
        17 => Some("\x1b[2~".to_string()),
        11 => Some("\x1b[5~".to_string()),
        12 => Some("\x1b[6~".to_string()),
        18 => Some("\x1b[Z".to_string()),
        19 => Some("\x1bOP".to_string()),
        20 => Some("\x1bOQ".to_string()),
        21 => Some("\x1bOR".to_string()),
        22 => Some("\x1bOS".to_string()),
        23 => Some("\x1b[15~".to_string()),
        24 => Some("\x1b[17~".to_string()),
        25 => Some("\x1b[18~".to_string()),
        26 => Some("\x1b[19~".to_string()),
        27 => Some("\x1b[20~".to_string()),
        28 => Some("\x1b[21~".to_string()),
        29 => Some("\x1b[23~".to_string()),
        30 => Some("\x1b[24~".to_string()),
        0 => Some("\r".to_string()),
        1 => Some("\t".to_string()),
        2 => Some("\x7f".to_string()),
        4 => Some("\x1b".to_string()),
        13 => Some("\x03".to_string()),
        14 => Some("\x04".to_string()),
        16 => Some("\x0c".to_string()),
        15 => Some("\x1a".to_string()),
        _ => None,
    };
    return_text(seq.as_deref().unwrap_or(""))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_encode_control(input: *const c_char) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let Some(ch) = text.chars().next() else {
        return return_text("");
    };
    let upper = ch.to_ascii_uppercase();
    let byte = if ('A'..='Z').contains(&upper) {
        Some((upper as u8 - b'A' + 1) as char)
    } else {
        match upper {
            ' ' | '@' => Some('\0'),
            '[' => Some('\x1b'),
            '\\' => Some('\x1c'),
            ']' => Some('\x1d'),
            '^' => Some('\x1e'),
            '_' => Some('\x1f'),
            _ => None,
        }
    };
    match byte {
        Some(ch) if ch != '\0' => return_text(&ch.to_string()),
        _ => return_text(""),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_encode_paste(
    input: *const c_char,
    bracketed: c_int,
) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
    let normalized = strip_controls(&normalized);
    let normalized = if bracketed != 0 {
        format!("\x1b[200~{normalized}\x1b[201~")
    } else {
        normalized
    };
    return_text(&normalized)
}

fn strip_controls(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            i += 1;
            if i >= chars.len() {
                break;
            }
            match chars[i] {
                '[' => {
                    i += 1;
                    while i < chars.len() {
                        let c = chars[i];
                        i += 1;
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                ']' => {
                    i += 1;
                    while i < chars.len() {
                        if chars[i] == '\x07' {
                            i += 1;
                            break;
                        }
                        if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                'P' | '^' | '_' | 'X' => {
                    i += 1;
                    while i < chars.len() {
                        if chars[i] == '\x07' {
                            i += 1;
                            break;
                        }
                        if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => i += 1,
            }
            continue;
        }
        if matches!(ch, '\t' | '\r' | '\n') {
            out.push(ch);
        } else if ch >= '\x20' && !(ch >= '\u{0080}' && ch <= '\u{009f}') {
            out.push(ch);
        }
        i += 1;
    }
    out
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_terminal_extract_urls(input: *const c_char, max: c_int) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let max = max.max(0) as usize;
    if max == 0 {
        return return_text("[]");
    }
    let lower = text.to_lowercase();
    let mut starts = Vec::new();
    let mut pos = 0usize;
    while pos < lower.len() {
        let http = lower[pos..].find("http").map(|i| pos + i);
        let www = lower[pos..].find("www.").map(|i| pos + i);
        let next = match (http, www) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(next) = next else {
            break;
        };
        if next > 0 && text.as_bytes()[next - 1].is_ascii_alphanumeric() {
            pos = next + 1;
            continue;
        }
        starts.push(next);
        pos = next + 1;
    }
    let mut seen = std::collections::HashSet::<String>::new();
    let mut urls = Vec::<String>::new();
    for offset in starts {
        let tail = &text[offset..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | ']'))
            .unwrap_or(tail.len());
        let mut candidate = tail[..end]
            .trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')'))
            .to_string();
        if candidate.len() < 9 || candidate.len() > 2048 {
            continue;
        }
        if candidate.to_lowercase().starts_with("www.") {
            candidate = "https://".to_string() + &candidate;
        }
        let lower_candidate = candidate.to_lowercase();
        if !lower_candidate.starts_with("http://") && !lower_candidate.starts_with("https://") {
            continue;
        }
        let rest = candidate.split_once("://").map(|(_, r)| r).unwrap_or("");
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty() {
            continue;
        }
        if seen.insert(lower_candidate) {
            urls.push(candidate);
            if urls.len() >= max {
                break;
            }
        }
    }
    let json = urls
        .iter()
        .map(|url| format!("\"{}\"", json_escape(url)))
        .collect::<Vec<_>>()
        .join(",");
    return_text(&format!("[{json}]"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opsdesk_free_string;
    use std::ffi::{CStr, CString};

    fn text(ptr: *mut c_char) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let value = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        opsdesk_free_string(ptr);
        value
    }

    #[test]
    fn rust_terminal_handles_alt_screen_and_colon_sgr() {
        let mut terminal = TerminalBuffer::new(20, 5);
        terminal.feed("main");
        terminal.feed("\x1b[38:2::1:2:3mX");
        assert!(terminal.spans(false).contains("\"fgRgb\":66051"));
        terminal.feed("\x1b[?1049hALT");
        assert_eq!(terminal.visible(), "ALT");
        terminal.feed("\x1b[?1049l");
        assert!(terminal.visible().contains("main"));
    }

    #[test]
    fn rust_terminal_key_paste_and_links() {
        assert_eq!(text(opsdesk_terminal_encode_key(5, 0)), "\x1b[A");
        assert_eq!(text(opsdesk_terminal_encode_key(5, 1)), "\x1bOA");
        let paste = CString::new("x\x1b[201~y").unwrap();
        assert_eq!(
            text(opsdesk_terminal_encode_paste(paste.as_ptr(), 1)),
            "\x1b[200~xy\x1b[201~"
        );
        let urls = CString::new("https://example.com/a and www.example.org/b").unwrap();
        assert_eq!(
            text(opsdesk_terminal_extract_urls(urls.as_ptr(), 20)),
            "[\"https://example.com/a\",\"https://www.example.org/b\"]"
        );
    }
}
