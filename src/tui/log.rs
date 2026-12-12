use std::{
    collections::VecDeque,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
};

use termina::event::KeyCode;

use crate::input::wrap;

struct Block {
    bytes: Range<u64>,
    rows: Vec<String>,
}

pub(super) struct Log<R> {
    reader: R,
    end: u64,
    width: usize,
    blocks: VecDeque<Block>,
    first: usize,
}

impl<R: Read + Seek> Log<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            end: 0,
            width: 0,
            blocks: VecDeque::new(),
            first: 0,
        }
    }

    fn block(&mut self, at: u64, backward: bool) -> io::Result<Block> {
        let mut bytes = Vec::new();
        let mut size = 8192;
        // Join blocks at newlines so UTF-8 and soft wrapping never depend on the read direction.
        let (start, end, text) = loop {
            let start = if backward {
                at.saturating_sub(size)
            } else {
                at
            };
            let end = if backward {
                at
            } else {
                (at + size).min(self.end)
            };
            self.reader.seek(SeekFrom::Start(start))?;
            bytes.resize((end - start) as usize, 0);
            self.reader.read_exact(&mut bytes)?;
            if backward && start != 0 {
                if let Some(i) = bytes[..bytes.len() - 1].iter().position(|&b| b == b'\n') {
                    break (start + i as u64 + 1, end, &bytes[i + 1..]);
                }
            } else if !backward && end != self.end {
                if let Some(i) = bytes.iter().rposition(|&b| b == b'\n') {
                    break (start, start + i as u64 + 1, &bytes[..=i]);
                }
            } else {
                break (start, end, bytes.as_slice());
            }
            size *= 2;
        };
        let rows = String::from_utf8_lossy(text)
            .lines()
            .flat_map(|line| wrap(line, self.width))
            .collect();
        Ok(Block {
            bytes: start..end,
            rows,
        })
    }

    pub fn page(
        &mut self,
        width: usize,
        count: usize,
        key: Option<KeyCode>,
    ) -> io::Result<impl Iterator<Item = &str>> {
        if width != self.width || matches!(key, Some(KeyCode::Home | KeyCode::End)) {
            self.end = self.reader.seek(SeekFrom::End(0))?;
            self.width = width;
            self.blocks.clear();
            self.first = 0;
        }
        let mut total = self
            .blocks
            .iter()
            .map(|block| block.rows.len())
            .sum::<usize>();
        let mut first = self.first as isize
            + match key {
                Some(KeyCode::Up) => -1,
                Some(KeyCode::Down) => 1,
                Some(KeyCode::PageUp) => -(count as isize),
                Some(KeyCode::PageDown) => count as isize,
                _ => 0,
            };
        let anchor = if key == Some(KeyCode::Home) {
            0
        } else {
            self.end
        };
        let mut end = self.blocks.back().map_or(anchor, |b| b.bytes.end);
        while first.max(0) as usize + count > total && end < self.end {
            let block = self.block(end, false)?;
            end = block.bytes.end;
            total += block.rows.len();
            self.blocks.push_back(block);
        }
        first = first.min(total as isize - count as isize);
        let mut start = self.blocks.front().map_or(end, |b| b.bytes.start);
        while first < 0 && start > 0 {
            let block = self.block(start, true)?;
            start = block.bytes.start;
            first += block.rows.len() as isize;
            total += block.rows.len();
            self.blocks.push_front(block);
        }
        self.first = first.max(0) as usize;
        while let Some(block) = self.blocks.front()
            && block.rows.len() <= self.first
        {
            self.first -= block.rows.len();
            total -= block.rows.len();
            self.blocks.pop_front();
        }
        while let Some(block) = self.blocks.back()
            && total - block.rows.len() >= self.first + count
        {
            total -= block.rows.len();
            self.blocks.pop_back();
        }
        Ok(self
            .blocks
            .iter()
            .flat_map(|block| &block.rows)
            .skip(self.first)
            .take(count)
            .map(String::as_str))
    }
}
