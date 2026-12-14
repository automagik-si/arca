//! Bounded AWS Query responses. Keep the hierarchy so names from unrelated
//! subtrees cannot satisfy a required field. Reject ambiguous scalar values.
use crate::{Failure, Result};
use quick_xml::{Reader, events::Event};

const BAD: Failure = Failure::Incomplete;

#[derive(Default)]
pub struct Element {
    pub name: String,
    value: String,
    pub children: Vec<Element>,
}

impl Element {
    pub fn optional(&self, name: &str) -> Result<Option<&Self>> {
        let mut matches = self.children.iter().filter(|e| e.name == name);
        let first = matches.next();
        if matches.next().is_some() {
            return Err(BAD);
        }
        Ok(first)
    }

    pub fn child(&self, name: &str) -> Result<&Self> {
        self.optional(name)?.ok_or(BAD)
    }

    pub fn scalar(&self) -> Result<&str> {
        if !self.children.is_empty() || self.value.trim().is_empty() {
            return Err(BAD);
        }
        Ok(&self.value)
    }

    pub fn text(&self, name: &str) -> Result<&str> {
        self.child(name)?.scalar()
    }

    pub fn maybe(&self, name: &str) -> Result<Option<&str>> {
        self.optional(name)?.map(Self::scalar).transpose()
    }

    pub fn rows(&self, item: &str) -> Result<&[Self]> {
        if !self.value.trim().is_empty() || self.children.iter().any(|e| e.name != item) {
            return Err(BAD);
        }
        Ok(&self.children)
    }

    pub fn only(&self, allowed: &[&str]) -> Result<()> {
        if self
            .children
            .iter()
            .any(|e| !allowed.contains(&e.name.as_str()))
        {
            return Err(BAD);
        }
        Ok(())
    }
}

pub fn parse(bytes: &[u8], expected: &str) -> Result<Element> {
    let utf8 = std::str::from_utf8(bytes).map_err(|_| BAD)?;
    let mut reader = Reader::from_str(utf8);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = vec![Element::default()];
    let mut remaining = 100_000usize;
    let mut declaration = false;
    loop {
        let current = stack.last_mut().ok_or(BAD)?;
        match reader.read_event().map_err(|_| BAD)? {
            Event::Decl(d)
                if !declaration && current.name.is_empty() && current.children.is_empty() =>
            {
                d.version().map_err(|_| BAD)?;
                declaration = true;
            }
            Event::Start(e) => {
                remaining = remaining.checked_sub(1).ok_or(BAD)?;
                let name = e.name().as_ref().to_owned();
                if stack.len() > 48
                    || name.is_empty()
                    || !name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                {
                    return Err(BAD);
                }
                for attr in e.attributes() {
                    let attr = attr.map_err(|_| BAD)?;
                    if attr.key.as_ref() != "xmlns" {
                        return Err(BAD);
                    }
                }
                stack.push(Element {
                    name,
                    ..Default::default()
                });
            }
            Event::Text(t) => current.value.push_str(t.as_ref()),
            Event::GeneralRef(r) => {
                let name = r.as_ref();
                current
                    .value
                    .push_str(&quick_xml::escape::unescape(&format!("&{name};")).map_err(|_| BAD)?);
            }
            Event::End(_) => {
                let child = stack.pop().ok_or(BAD)?;
                if !child.children.is_empty() && !child.value.trim().is_empty() {
                    return Err(BAD);
                }
                stack.last_mut().ok_or(BAD)?.children.push(child);
            }
            Event::Eof if stack.len() == 1 => {
                let mut root = stack.pop().ok_or(BAD)?;
                if root.children.len() != 1 || !root.value.trim().is_empty() {
                    return Err(BAD);
                }
                let doc = root.children.pop().ok_or(BAD)?;
                if doc.name != expected {
                    return Err(BAD);
                }
                return Ok(doc);
            }
            _ => return Err(BAD),
        }
    }
}
