//! A stretch of one recording's commands as one value (schema 12): each column apart,
//! what repeats in a stretch held once, in one zstd frame with a checksum. No I/O here:
//! rows in, bytes out, and back, with anything that does not read back whole an error.
//!
//! A command's id is not stored where it is the one the model derives from the command's
//! recording and place in it, which is all of them but a test's.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::ops::Range;
use std::rc::Rc;

use ttx_id::Id;
use ttx_model::{Coord, command_id};

use super::Error;
use super::text_store::Packer;

/// Bytes of an id, as stored.
pub(super) type IdBytes = [u8; 16];

/// How long after its first command a block's last may start, in nanoseconds: what a
/// reader looking for an instant adds to find every block that can hold it.
pub(super) const SPAN: i64 = 3_600_000_000_000;

/// How far below its first command's start a block's number may lie, taken off [`SPAN`]
/// where rows are cut: two blocks that start at one instant need two numbers.
const NUMBERED: i64 = 1_000_000;

/// Commands in a block, unless more start at the instant it would be cut at. Measured on
/// 31 million rows: 1,024 gave 21 bytes a command, and a page of 50 opens one or two.
pub(super) const CAP: usize = 1024;

/// The most a block unpacks to. A thousand commands are about 30 KB.
const LARGEST: usize = 1 << 28;

/// One command, with its text, directory and output's destination by number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Row {
    pub(super) id: IdBytes,
    pub(super) segment: IdBytes,
    pub(super) offset: i64,
    pub(super) byte: i64,
    pub(super) start: i64,
    pub(super) end: Option<i64>,
    pub(super) line: Option<i64>,
    pub(super) exit: Option<i64>,
    pub(super) dir: Option<i64>,
    pub(super) method: Rc<str>,
    pub(super) submission: Option<IdBytes>,
    pub(super) rule: i64,
    pub(super) principal: Option<Rc<str>>,
    pub(super) pid: Option<i64>,
    pub(super) ppid: Option<i64>,
    pub(super) stdio: Option<i64>,
    pub(super) cid: Option<i64>,
    pub(super) output: Option<i64>,
}

impl Row {
    /// The order rows have in a block, and blocks in a recording.
    pub(super) fn order(&self) -> (i64, IdBytes) {
        (self.start, self.id)
    }

    /// The id the model gives this row in `terminal`'s recording, which need not be stored.
    fn derived(&self, terminal: Option<Id>) -> Option<IdBytes> {
        derived(terminal, &self.segment, self.offset, self.byte, self.start)
    }

    /// Whether this row's id must be stored: it is not the derived one.
    pub(super) fn named(&self, terminal: Option<Id>) -> bool {
        self.derived(terminal) != Some(self.id)
    }
}

/// The recording's id at the end of its key, by which its commands' ids are derived.
pub(super) fn terminal_of(key: &str) -> Option<Id> {
    Id::parse_canonical(key.rsplit('/').next()?)
}

fn derived(
    terminal: Option<Id>,
    segment: &IdBytes,
    offset: i64,
    byte: i64,
    start: i64,
) -> Option<IdBytes> {
    let at = Coord {
        segment: Id::from_bytes(*segment),
        offset: u64::try_from(offset).ok()?,
        byte: u32::try_from(byte).ok()?,
    };
    Some(command_id(terminal?, at, u64::try_from(start).ok()?).to_bytes())
}

/// The columns held as numbers, in the order they are written.
#[derive(Clone, Copy)]
enum Number {
    Offset,
    Byte,
    Start,
    Duration,
    Line,
    Exit,
    Dir,
    Rule,
    Pid,
    Ppid,
    Stdio,
    Cid,
    Output,
}

/// How many [`Number`] columns there are; the others follow them.
const NUMBERS: usize = 13;
const SEGMENTS: usize = NUMBERS;
const METHODS: usize = NUMBERS + 1;
const SUBMISSIONS: usize = NUMBERS + 2;
const PRINCIPALS: usize = NUMBERS + 3;
const IDS: usize = NUMBERS + 4;
const COLUMNS: usize = NUMBERS + 5;

const NUMBER_COLUMNS: [Number; NUMBERS] = [
    Number::Offset,
    Number::Byte,
    Number::Start,
    Number::Duration,
    Number::Line,
    Number::Exit,
    Number::Dir,
    Number::Rule,
    Number::Pid,
    Number::Ppid,
    Number::Stdio,
    Number::Cid,
    Number::Output,
];

impl Number {
    /// Whether a value is written as its distance from the one before it.
    fn delta(self) -> bool {
        matches!(
            self,
            Number::Offset
                | Number::Byte
                | Number::Start
                | Number::Pid
                | Number::Ppid
                | Number::Cid
        )
    }

    /// What this column writes of `row`: an end as how long the command ran, and the
    /// kernel's start time as its distance from ours, which it runs beside.
    fn of(self, row: &Row) -> Option<i64> {
        match self {
            Number::Offset => Some(row.offset),
            Number::Byte => Some(row.byte),
            Number::Start => Some(row.start),
            Number::Duration => row.end.map(|end| end.wrapping_sub(row.start)),
            Number::Line => row.line,
            Number::Exit => row.exit,
            Number::Dir => row.dir,
            Number::Rule => Some(row.rule),
            Number::Pid => row.pid,
            Number::Ppid => row.ppid,
            Number::Stdio => row.stdio,
            Number::Cid => row.cid.map(|cid| cid.wrapping_sub(row.start)),
            Number::Output => row.output,
        }
    }
}

/// A length or a count.
fn put(out: &mut Vec<u8>, mut n: u64) {
    while n > 0x7f {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A value that may be missing: 0, or one more than the value zigzagged, which is 65 bits
/// at the most.
fn put_number(out: &mut Vec<u8>, value: Option<i64>) {
    let Some(value) = value else {
        out.push(0);
        return;
    };
    let zigzag = ((value << 1) ^ (value >> 63)) as u64;
    match zigzag.checked_add(1) {
        Some(n) => put(out, n),
        None => {
            out.extend_from_slice(&[0x80; 9]);
            out.push(2);
        }
    }
}

/// What is wrong with a block that does not read back.
fn damaged(what: &str) -> Error {
    Error::Damaged(format!("a command block's {what}"))
}

/// The unread rest of one column.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The low 63 bits of a number and the two above them.
    fn split(&mut self) -> Option<(u64, u8)> {
        let mut low = 0_u64;
        for at in 0..10 {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            if at == 9 {
                return (byte < 0x80).then_some((low, byte));
            }
            low |= u64::from(byte & 0x7f) << (7 * at);
            if byte < 0x80 {
                return Some((low, 0));
            }
        }
        None
    }

    fn count(&mut self) -> Option<usize> {
        match self.split()? {
            (low, 0) => usize::try_from(low).ok(),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<Option<i64>> {
        let zigzag = match self.split()? {
            (0, 0) => return Some(None),
            (low, 0) => low - 1,
            (low, 1) => (1 << 63 | low) - 1,
            (0, 2) => u64::MAX,
            _ => return None,
        };
        Some(Some((zigzag >> 1) as i64 ^ -((zigzag & 1) as i64)))
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }
}

/// A column of few different values: each once, and which of them each row has.
struct Named<T> {
    values: Vec<T>,
    at: Vec<usize>,
}

impl<T> Named<T> {
    fn get(&self, row: usize) -> &T {
        &self.values[self.at[row]]
    }
}

/// Write a column of values that repeat.
fn put_named<T: Eq + Hash>(
    out: &mut Vec<u8>,
    values: impl Iterator<Item = T>,
    write: impl Fn(&mut Vec<u8>, &T),
) {
    let mut numbers: HashMap<Rc<T>, i64> = HashMap::new();
    let mut each: Vec<Rc<T>> = Vec::new();
    let mut at = Vec::new();
    for value in values {
        let next = each.len() as i64;
        let value = Rc::new(value);
        at.push(*numbers.entry(value.clone()).or_insert_with(|| {
            each.push(value);
            next
        }));
    }
    put(out, each.len() as u64);
    let mut bytes = Vec::new();
    for value in &each {
        bytes.clear();
        write(&mut bytes, value);
        put(out, bytes.len() as u64);
        out.extend_from_slice(&bytes);
    }
    if each.len() > 1 {
        let mut last = 0;
        for n in at {
            put_number(out, Some(n - last));
            last = n;
        }
    }
}

/// A value that may be missing, within a [`Named`] column: nothing, or 1 and its bytes.
fn put_optional(out: &mut Vec<u8>, value: Option<&[u8]>) {
    if let Some(value) = value {
        out.push(1);
        out.extend_from_slice(value);
    }
}

fn optional<T>(bytes: &[u8], read: impl Fn(&[u8]) -> Option<T>) -> Option<Option<T>> {
    match bytes.split_first() {
        None => Some(None),
        Some((1, value)) => read(value).map(Some),
        Some(_) => None,
    }
}

fn text(bytes: &[u8]) -> Option<Rc<str>> {
    std::str::from_utf8(bytes).ok().map(Rc::from)
}

fn id(bytes: &[u8]) -> Option<IdBytes> {
    bytes.try_into().ok()
}

/// A block as its row in the store holds it.
#[derive(Debug)]
pub(super) struct Packed {
    pub(super) n: i64,

    /// Bytes `z` unpacks to.
    pub(super) raw: i64,

    pub(super) z: Vec<u8>,
}

/// Pack `rows`, in order, of the recording whose id is `terminal`.
pub(super) fn pack(
    packer: &mut Packer,
    terminal: Option<Id>,
    rows: &[Row],
) -> Result<Packed, Error> {
    let mut lengths = Vec::with_capacity(COLUMNS * 2);
    let mut body = Vec::with_capacity(rows.len() * 32);
    let mut written = 0;
    let mut end_column = |body: &Vec<u8>| {
        put(&mut lengths, (body.len() - written) as u64);
        written = body.len();
    };
    for column in NUMBER_COLUMNS {
        let mut last = 0_i64;
        for row in rows {
            let value = column.of(row).map(|value| {
                if column.delta() {
                    let step = value.wrapping_sub(last);
                    last = value;
                    step
                } else {
                    value
                }
            });
            put_number(&mut body, value);
        }
        end_column(&body);
    }
    put_named(&mut body, rows.iter().map(|r| r.segment), |out, id| {
        out.extend_from_slice(id);
    });
    end_column(&body);
    put_named(&mut body, rows.iter().map(|r| &r.method), |out, method| {
        out.extend_from_slice(method.as_bytes());
    });
    end_column(&body);
    put_named(&mut body, rows.iter().map(|r| r.submission), |out, id| {
        put_optional(out, id.as_ref().map(|id| id.as_slice()));
    });
    end_column(&body);
    put_named(&mut body, rows.iter().map(|r| &r.principal), |out, name| {
        put_optional(out, name.as_ref().map(|name| name.as_bytes()));
    });
    end_column(&body);
    let named: Vec<bool> = rows.iter().map(|row| row.named(terminal)).collect();
    if named.contains(&true) {
        for (row, named) in rows.iter().zip(named) {
            put_optional(&mut body, named.then_some(row.id.as_slice()));
            if !named {
                body.push(0);
            }
        }
    }
    end_column(&body);
    lengths.extend_from_slice(&body);
    if lengths.len() > LARGEST {
        return Err(Error::Compress(std::io::Error::other(
            "more commands start at one instant than a block holds",
        )));
    }
    Ok(Packed {
        n: rows.len() as i64,
        raw: lengths.len() as i64,
        z: packer.frame(&lengths)?,
    })
}

/// A block read from the store. A column is read when it is first asked for: a search
/// reads four of them of blocks it opens by the thousand.
pub(super) struct Block {
    pub(super) place: i64,
    terminal: Option<Id>,
    n: usize,
    bytes: Vec<u8>,
    columns: [Range<usize>; COLUMNS],
    numbers: [OnceCell<Vec<Option<i64>>>; NUMBERS],
    starts: OnceCell<Vec<i64>>,
    latest_end: OnceCell<i64>,
    segments: OnceCell<Named<IdBytes>>,
    methods: OnceCell<Named<Rc<str>>>,
    submissions: OnceCell<Named<Option<IdBytes>>>,
    principals: OnceCell<Named<Option<Rc<str>>>>,

    /// The ids that are not derived; empty where all are.
    ids: OnceCell<Vec<Option<IdBytes>>>,
}

/// The cell's value, made on first use where that succeeds.
fn once<'a, T>(
    cell: &'a OnceCell<T>,
    make: impl FnOnce() -> Option<T>,
    what: &str,
) -> Result<&'a T, Error> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = make().ok_or_else(|| damaged(what))?;
    Ok(cell.get_or_init(|| value))
}

/// What the store says of a block beside its bytes, which they are held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Head {
    /// The block's number: its first command's start, or a little less.
    pub(super) id: i64,

    pub(super) place: i64,

    /// Its last command's start.
    pub(super) last: i64,

    pub(super) n: i64,
}

impl Block {
    /// Unpack the block `head` describes from `z`, which holds `raw` bytes.
    pub(super) fn unpack(
        head: Head,
        terminal: Option<Id>,
        raw: i64,
        z: &[u8],
    ) -> Result<Block, Error> {
        let len = usize::try_from(raw)
            .ok()
            .filter(|len| *len <= LARGEST)
            .ok_or_else(|| damaged("size"))?;
        // Every row takes a byte at least of every number column.
        let n = usize::try_from(head.n)
            .ok()
            .filter(|n| *n > 0 && *n <= len / NUMBERS)
            .ok_or_else(|| damaged("count"))?;
        let bytes = zstd::bulk::decompress(z, len).map_err(|e| damaged(&format!("frame: {e}")))?;
        if bytes.len() != len {
            return Err(damaged("size"));
        }
        let columns = Self::columns(&bytes).ok_or_else(|| damaged("columns"))?;
        let block = Block {
            place: head.place,
            terminal,
            n,
            bytes,
            columns,
            numbers: [const { OnceCell::new() }; NUMBERS],
            starts: OnceCell::new(),
            latest_end: OnceCell::new(),
            segments: OnceCell::new(),
            methods: OnceCell::new(),
            submissions: OnceCell::new(),
            principals: OnceCell::new(),
            ids: OnceCell::new(),
        };
        let starts = block.starts()?;
        if starts[0] < head.id || starts[n - 1] != head.last || !starts.is_sorted() {
            return Err(damaged("times"));
        }
        Ok(block)
    }

    /// Where each column lies in the unpacked bytes, which they fill exactly.
    fn columns(bytes: &[u8]) -> Option<[Range<usize>; COLUMNS]> {
        let mut header = Reader(bytes);
        let mut lengths = [0; COLUMNS];
        for len in &mut lengths {
            *len = header.count()?;
        }
        let mut at = bytes.len() - header.0.len();
        let mut columns = [const { 0..0 }; COLUMNS];
        for (column, len) in columns.iter_mut().zip(lengths) {
            let end = at.checked_add(len)?;
            *column = at..end;
            at = end;
        }
        (at == bytes.len()).then_some(columns)
    }

    pub(super) fn len(&self) -> usize {
        self.n
    }

    fn reader(&self, column: usize) -> Reader<'_> {
        Reader(&self.bytes[self.columns[column].clone()])
    }

    fn numbers(&self, column: Number) -> Result<&[Option<i64>], Error> {
        let read = || {
            let mut from = self.reader(column as usize);
            let mut last = 0_i64;
            let mut values = Vec::with_capacity(self.n);
            for _ in 0..self.n {
                let mut value = from.number()?;
                if let Some(value) = value.as_mut().filter(|_| column.delta()) {
                    last = last.wrapping_add(*value);
                    *value = last;
                }
                values.push(value);
            }
            from.0.is_empty().then_some(values)
        };
        once(&self.numbers[column as usize], read, "numbers").map(Vec::as_slice)
    }

    /// Every row's start, ascending.
    pub(super) fn starts(&self) -> Result<&[i64], Error> {
        let all = self.numbers(Number::Start)?;
        once(&self.starts, || all.iter().copied().collect(), "starts").map(Vec::as_slice)
    }

    pub(super) fn end(&self, row: usize) -> Result<Option<i64>, Error> {
        let start = self.starts()?[row];
        Ok(self.numbers(Number::Duration)?[row].map(|ran| start.wrapping_add(ran)))
    }

    /// The latest end in the block; one still running, or whose end was not seen, has none
    /// and counts as the latest there is.
    pub(super) fn latest_end(&self) -> Result<i64, Error> {
        if let Some(end) = self.latest_end.get() {
            return Ok(*end);
        }
        let mut latest = i64::MIN;
        for row in 0..self.n {
            latest = latest.max(self.end(row)?.unwrap_or(i64::MAX));
        }
        Ok(*self.latest_end.get_or_init(|| latest))
    }

    fn required(&self, column: Number, row: usize) -> Result<i64, Error> {
        self.numbers(column)?[row].ok_or_else(|| damaged("numbers"))
    }

    pub(super) fn offset(&self, row: usize) -> Result<i64, Error> {
        self.required(Number::Offset, row)
    }

    pub(super) fn byte(&self, row: usize) -> Result<i64, Error> {
        self.required(Number::Byte, row)
    }

    pub(super) fn line(&self, row: usize) -> Result<Option<i64>, Error> {
        Ok(self.numbers(Number::Line)?[row])
    }

    pub(super) fn exit(&self, row: usize) -> Result<Option<i64>, Error> {
        Ok(self.numbers(Number::Exit)?[row])
    }

    pub(super) fn dir(&self, row: usize) -> Result<Option<i64>, Error> {
        Ok(self.numbers(Number::Dir)?[row])
    }

    fn named<'a, T>(
        &'a self,
        cell: &'a OnceCell<Named<T>>,
        column: usize,
        value: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<&'a Named<T>, Error> {
        let read = || {
            let mut from = self.reader(column);
            let count = from.count()?;
            if count == 0 || count > self.n {
                return None;
            }
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                let len = from.count()?;
                values.push(value(from.bytes(len)?)?);
            }
            let mut at = vec![0; self.n];
            if count > 1 {
                let mut last = 0_i64;
                for at in &mut at {
                    last = last.checked_add(from.number()??)?;
                    *at = usize::try_from(last).ok().filter(|at| *at < count)?;
                }
            }
            from.0.is_empty().then_some(Named { values, at })
        };
        once(cell, read, "names")
    }

    pub(super) fn segment(&self, row: usize) -> Result<IdBytes, Error> {
        Ok(*self.named(&self.segments, SEGMENTS, id)?.get(row))
    }

    pub(super) fn method(&self, row: usize) -> Result<Rc<str>, Error> {
        Ok(self.named(&self.methods, METHODS, text)?.get(row).clone())
    }

    fn submission(&self, row: usize) -> Result<Option<IdBytes>, Error> {
        let column = self.named(&self.submissions, SUBMISSIONS, |b| optional(b, id))?;
        Ok(*column.get(row))
    }

    pub(super) fn principal(&self, row: usize) -> Result<Option<Rc<str>>, Error> {
        let column = self.named(&self.principals, PRINCIPALS, |b| optional(b, text))?;
        Ok(column.get(row).clone())
    }

    /// A row's id: the one stored, or else the one derived.
    pub(super) fn id(&self, row: usize) -> Result<IdBytes, Error> {
        let read = || {
            let mut from = self.reader(IDS);
            if from.0.is_empty() {
                return Some(Vec::new());
            }
            let mut ids = Vec::with_capacity(self.n);
            for _ in 0..self.n {
                ids.push(match from.bytes(1)? {
                    [0] => None,
                    [1] => Some(id(from.bytes(16)?)?),
                    _ => return None,
                });
            }
            from.0.is_empty().then_some(ids)
        };
        let stored = once(&self.ids, read, "ids")?;
        if let Some(Some(id)) = stored.get(row) {
            return Ok(*id);
        }
        derived(
            self.terminal,
            &self.segment(row)?,
            self.offset(row)?,
            self.byte(row)?,
            self.starts()?[row],
        )
        .ok_or_else(|| damaged("ids"))
    }

    /// One row, every column read.
    pub(super) fn row(&self, row: usize) -> Result<Row, Error> {
        let start = self.starts()?[row];
        Ok(Row {
            id: self.id(row)?,
            segment: self.segment(row)?,
            offset: self.offset(row)?,
            byte: self.byte(row)?,
            start,
            end: self.end(row)?,
            line: self.line(row)?,
            exit: self.exit(row)?,
            dir: self.dir(row)?,
            method: self.method(row)?,
            submission: self.submission(row)?,
            rule: self.required(Number::Rule, row)?,
            principal: self.principal(row)?,
            pid: self.numbers(Number::Pid)?[row],
            ppid: self.numbers(Number::Ppid)?[row],
            stdio: self.numbers(Number::Stdio)?[row],
            cid: self.numbers(Number::Cid)?[row].map(|cid| cid.wrapping_add(start)),
            output: self.numbers(Number::Output)?[row],
        })
    }

    pub(super) fn rows(&self) -> Result<Vec<Row>, Error> {
        (0..self.n).map(|row| self.row(row)).collect()
    }
}

/// Where rows that start at `starts`, ascending, are cut into blocks. Never between two of
/// one instant, so an instant is in one block of a recording. The recording's `last`
/// stretch fills each block before the next; one inside it, which outgrew its block, is
/// cut evenly, so that rows inserted there one by one do not each make a block.
pub(super) fn cuts(starts: &[i64], last: bool) -> Vec<Range<usize>> {
    let mut cuts = Vec::new();
    let mut from = 0;
    while from < starts.len() {
        let near = starts[from..]
            .partition_point(|start| start.saturating_sub(starts[from]) < SPAN - NUMBERED);
        let size = if last {
            CAP
        } else {
            near.div_ceil(near.div_ceil(CAP))
        };
        let stretch_end = from + near;
        while from < stretch_end {
            let mut to = (from + size).min(stretch_end);
            while to < stretch_end && starts[to] == starts[to - 1] {
                to += 1;
            }
            cuts.push(from..to);
            from = to;
        }
    }
    cuts
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const KEY: &str = "runs/1000/01890a5d-ac96-774b-bcce-b302099a8057";

    pub(crate) fn row(start: i64, offset: i64) -> Row {
        let mut row = Row {
            id: [0; 16],
            segment: [7; 16],
            offset,
            byte: 3,
            start,
            end: Some(start.saturating_add(5)),
            line: Some(4),
            exit: Some(0),
            dir: None,
            method: "kernel-argv".into(),
            submission: None,
            rule: 8,
            principal: None,
            pid: Some(100 + offset),
            ppid: None,
            stdio: Some(2),
            cid: Some(start.saturating_sub(12_345)),
            output: None,
        };
        row.id = row.derived(terminal_of(KEY)).expect("canonical key");
        row
    }

    fn packed(rows: &[Row]) -> (Head, Packed) {
        let packed = pack(&mut Packer::new().unwrap(), terminal_of(KEY), rows).unwrap();
        let head = Head {
            id: rows[0].start,
            place: 1,
            last: rows[rows.len() - 1].start,
            n: packed.n,
        };
        (head, packed)
    }

    fn unpacked(rows: &[Row]) -> Vec<Row> {
        let (head, p) = packed(rows);
        Block::unpack(head, terminal_of(KEY), p.raw, &p.z)
            .and_then(|b| b.rows())
            .unwrap()
    }

    #[test]
    fn rows_read_back_whatever_their_columns_hold() {
        let mut odd = vec![row(0, 0), row(1_700_000_000_000_000_000, 1)];
        for value in [i64::MIN, -1, 0, 1, i64::MAX] {
            let mut r = row(i64::MAX, 2);
            r.end = Some(value);
            r.line = Some(value);
            r.exit = Some(value);
            r.dir = Some(value);
            r.rule = value;
            r.pid = Some(value);
            r.ppid = Some(value);
            r.stdio = Some(value);
            r.cid = Some(value);
            r.output = Some(value);
            r.offset = value;
            r.byte = value;
            r.id = [value as u8; 16];
            r.segment = [value as u8; 16];
            r.submission = Some([value as u8; 16]);
            r.principal = Some(if value == 0 { "" } else { "uid 1000" }.into());
            r.method = "".into();
            odd.push(r);
        }
        let mut missing = row(i64::MAX, 9);
        missing.end = None;
        missing.line = None;
        missing.exit = None;
        missing.pid = None;
        missing.stdio = None;
        missing.cid = None;
        odd.push(missing);
        assert_eq!(unpacked(&odd), odd);
        assert_eq!(unpacked(&odd[..1]), odd[..1]);
    }

    /// An id is left out only where the model gives it again; one that differs is kept.
    #[test]
    fn only_an_id_the_model_does_not_derive_is_stored() {
        let mut rows: Vec<Row> = (0..200).map(|i| row(i * 1000, i)).collect();
        let derived = packed(&rows).1.raw;
        rows[7].id[15] ^= 1;
        assert_eq!(unpacked(&rows), rows);
        assert_eq!(packed(&rows).1.raw - derived, 16 + 200 + 1, "one id stored");
        let (head, p) = packed(&rows[..3]);
        // The same bytes under another recording are other commands.
        let other = Block::unpack(head, Some(Id::from_u128(5)), p.raw, &p.z).unwrap();
        assert_ne!(other.id(0).unwrap(), rows[0].id);
    }

    /// Whatever is wrong with the stored bytes is an error, never a panic or other rows.
    #[test]
    fn damage_anywhere_in_a_block_is_an_error() {
        let rows: Vec<Row> = (0..40).map(|i| row(i * 1000, i)).collect();
        let (head, p) = packed(&rows);
        let read = |head: Head, raw: i64, z: &[u8]| {
            Block::unpack(head, terminal_of(KEY), raw, z).and_then(|b| b.rows())
        };
        for at in 0..p.z.len() {
            let mut z = p.z.clone();
            z[at] ^= 0x10;
            // A flipped bit the frame does not use reads as before.
            if let Ok(same) = read(head, p.raw, &z) {
                assert_eq!(same, rows, "byte {at}");
            }
            assert!(read(head, p.raw, &p.z[..at]).is_err(), "cut at {at}");
        }
        for wrong in [
            Head { n: 0, ..head },
            Head { n: -1, ..head },
            Head { n: 39, ..head },
            Head { n: 41, ..head },
            Head {
                n: i64::MAX,
                ..head
            },
            Head { id: 1, ..head },
            Head { last: 1, ..head },
        ] {
            assert!(read(wrong, p.raw, &p.z).is_err(), "{wrong:?}");
        }
        for raw in [-1, 0, p.raw - 1, p.raw + 1, i64::MAX] {
            assert!(read(head, raw, &p.z).is_err(), "{raw} bytes");
        }
    }

    /// Bytes with a good checksum that are not a block's: a fault of ours, or made so.
    #[test]
    fn unpacked_bytes_that_are_no_block_are_an_error() {
        let rows: Vec<Row> = (0..3).map(|i| row(i * 1000, i)).collect();
        let (head, p) = packed(&rows);
        let bytes = zstd::bulk::decompress(&p.z, p.raw as usize).unwrap();
        let mut packer = Packer::new().unwrap();
        for at in 0..bytes.len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut bytes = bytes.clone();
                bytes[at] ^= flip;
                let z = packer.frame(&bytes).unwrap();
                // Either an error or some other rows, as many of them.
                if let Ok(read) =
                    Block::unpack(head, terminal_of(KEY), p.raw, &z).and_then(|b| b.rows())
                {
                    assert_eq!(read.len(), 3);
                }
            }
        }
    }

    #[test]
    fn blocks_are_cut_by_count_and_span_but_never_within_an_instant() {
        let cap = CAP as i64;
        let steps: Vec<i64> = (0..2 * cap + 1).collect();
        assert_eq!(
            cuts(&steps, true),
            [0..CAP, CAP..2 * CAP, 2 * CAP..2 * CAP + 1]
        );
        let even = cuts(&steps[..CAP + 1], false);
        assert_eq!(even, [0..CAP / 2 + 1, CAP / 2 + 1..CAP + 1]);
        assert_eq!(cuts(&vec![5; 3 * CAP], true).len(), 1);
        assert_eq!(cuts(&[0, SPAN / 2, SPAN - 1, SPAN], true), [0..2, 2..4]);
        assert_eq!(cuts(&[i64::MIN, i64::MAX], true), [0..1, 1..2]);
        assert!(cuts(&[], true).is_empty());
    }
}
