/// UTF-8 safe single-line input buffer with cursor navigation and command history.
#[derive(Debug, Default)]
pub struct InputBuffer {
    text: String,
    cursor_byte: usize,
    history: Vec<String>,
    history_pos: Option<usize>,
}

impl InputBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn set_text(&mut self, new_text: impl Into<String>) {
        self.text = new_text.into();
        self.cursor_byte = self.text.len();
        self.history_pos = None;
    }

    /// Number of Unicode scalar values before the cursor (used for terminal column placement).
    pub fn cursor_char_col(&self) -> usize {
        self.text[..self.cursor_byte].chars().count()
    }

    pub fn insert_char(&mut self, ch: char) {
        self.text.insert(self.cursor_byte, ch);
        self.cursor_byte += ch.len_utf8();
        self.history_pos = None;
    }

    pub fn backspace(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        let prev = self.prev_char_boundary(self.cursor_byte);
        self.text.drain(prev..self.cursor_byte);
        self.cursor_byte = prev;
        self.history_pos = None;
    }

    pub fn delete(&mut self) {
        if self.cursor_byte >= self.text.len() {
            return;
        }
        let next = self.next_char_boundary(self.cursor_byte);
        self.text.drain(self.cursor_byte..next);
        self.history_pos = None;
    }

    pub fn move_left(&mut self) {
        if self.cursor_byte > 0 {
            self.cursor_byte = self.prev_char_boundary(self.cursor_byte);
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor_byte < self.text.len() {
            self.cursor_byte = self.next_char_boundary(self.cursor_byte);
        }
    }

    pub fn move_home(&mut self) {
        self.cursor_byte = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor_byte = self.text.len();
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let idx = match self.history_pos {
            None => self.history.len() - 1,
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_pos = Some(idx);
        self.text = self.history[idx].clone();
        self.cursor_byte = self.text.len();
    }

    pub fn history_next(&mut self) {
        let Some(pos) = self.history_pos else {
            return;
        };
        if pos + 1 < self.history.len() {
            let next = pos + 1;
            self.history_pos = Some(next);
            self.text = self.history[next].clone();
        } else {
            self.history_pos = None;
            self.text.clear();
        }
        self.cursor_byte = self.text.len();
    }

    /// Submits and clears the buffer, recording non-empty lines in history.
    pub fn submit(&mut self) -> String {
        let submitted = std::mem::take(&mut self.text);
        self.cursor_byte = 0;
        self.history_pos = None;
        if !submitted.trim().is_empty()
            && self.history.last().map(String::as_str) != Some(submitted.as_str())
        {
            self.history.push(submitted.clone());
        }
        submitted
    }

    fn prev_char_boundary(&self, byte_idx: usize) -> usize {
        self.text[..byte_idx]
            .char_indices()
            .next_back()
            .map(|(idx, _)| idx)
            .unwrap_or(0)
    }

    fn next_char_boundary(&self, byte_idx: usize) -> usize {
        self.text[byte_idx..]
            .chars()
            .next()
            .map(|c| byte_idx + c.len_utf8())
            .unwrap_or(self.text.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_vietnamese_utf8_text_without_panicking() {
        let mut buf = InputBuffer::new();
        for c in "Chào bạn".chars() {
            buf.insert_char(c);
        }
        assert_eq!(buf.cursor_char_col(), 8);

        buf.move_left();
        buf.backspace(); // removes 'ạ' -> "Chào bn"
        assert_eq!(buf.text(), "Chào bn");

        buf.move_home();
        buf.delete(); // removes 'C' -> "hào bn"
        assert_eq!(buf.text(), "hào bn");

        let out = buf.submit();
        assert_eq!(out, "hào bn");
        assert_eq!(buf.text(), "");
        assert_eq!(buf.cursor_char_col(), 0);
    }
}
