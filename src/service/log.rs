use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Write},
    path::PathBuf,
};

const LIMIT: u64 = 16 * 1024 * 1024;

pub(super) struct Log {
    path: PathBuf,
    file: File,
    size: u64,
}

impl Log {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { path, file, size })
    }

    pub fn append(&mut self, line: &[u8]) -> io::Result<()> {
        for bytes in line.chunks(LIMIT as usize) {
            if self.size + bytes.len() as u64 > LIMIT {
                fs::rename(&self.path, self.path.with_added_extension("1"))?;
                self.file = OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .open(&self.path)?;
                self.size = 0;
            }
            self.file.write_all(bytes)?;
            self.size += bytes.len() as u64;
        }
        Ok(())
    }

    pub fn copy(&mut self, reader: &mut impl BufRead) -> io::Result<()> {
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? != 0 {
            self.append(&line)?;
            line.clear();
        }
        Ok(())
    }
}
