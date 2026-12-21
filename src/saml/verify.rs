//! Structural checks on a SAML Response before its signatures are verified.
//!
//! The cryptographic check is done by samael (libxmlsec1, exclusive c14n):
//! every `<ds:Signature>` in the document must verify against the IdP
//! certificate, and everything no signature covers is removed before the
//! assertion is read. These checks run first and narrow the document to the
//! one shape that verification is sound for, so the element that is verified
//! is the element that is consumed:
//!
//! - UTF-8 only (in another encoding the DOCTYPE check cannot see the
//!   DOCTYPE), and no DOCTYPE, comments or processing instructions (entity
//!   tricks, and the comment-truncation attack on `NameID`, where a comment
//!   is invisible to the canonicalised signature but splits the text the SP
//!   reads);
//! - the root is a single `samlp:Response`, carrying exactly one
//!   `saml:Assertion`, as a direct child, and no `EncryptedAssertion`;
//! - no element carries more than one ID attribute (`ID`, `id`, `xml:id` or
//!   any namespaced `ID`), and no ID value occurs twice, so a `#ref` cannot
//!   resolve to an attacker's copy of the signed element (signature
//!   wrapping);
//! - every signature is a direct child of the Response or of the Assertion,
//!   has exactly one `Reference`, and that Reference names the ID of the
//!   element it sits in (an enveloped signature over its own parent);
//! - no `ds:Object` (content a signature carries without covering it);
//! - no element with more than [`MAX_ATTRIBUTES`] attributes, checked on the
//!   text before it is parsed: libxml2 before 2.12 takes quadratic time in
//!   the number of attributes of an element;
//! - at least one such signature exists: an unsigned response never reaches
//!   the parser.

use anyhow::{anyhow, bail, Result};
use libxml::parser::Parser;
use libxml::tree::{Node, NodeType};
use std::collections::HashSet;

const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

fn is(node: &Node, ns: &str, name: &str) -> bool {
    node.get_name() == name
        && node
            .get_namespace()
            .map(|n| n.get_href() == ns)
            .unwrap_or(false)
}

fn same(a: &Node, b: &Node) -> bool {
    a.node_ptr() == b.node_ptr()
}

/// The most attributes (namespace declarations included) an element may have.
/// SAML defines fewer than ten for any element.
const MAX_ATTRIBUTES: usize = 100;

/// Check that `xml` is a SAML Response of the shape described in the module
/// documentation. Does not verify any signature.
pub fn check_response_structure(xml: &str) -> Result<()> {
    // Only UTF-8 is read: libxml2 would otherwise decode the bytes in the
    // declared (UTF-7, ...) or detected (UTF-16, UCS-4) encoding, in which
    // the text checks below cannot see a DOCTYPE.
    check_utf8_only(xml)?;

    // SAML responses never carry a DTD; refuse before any parser sees one.
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        bail!("SAML response contains a DTD");
    }

    check_attribute_counts(xml)?;

    let doc = Parser::default()
        .parse_string(xml)
        .map_err(|e| anyhow!("SAML response is not well-formed XML: {e:?}"))?;
    // And whatever got past the text checks: no DTD in the parsed document.
    // SAFETY: `doc` owns a valid xmlDoc for as long as it lives.
    let has_dtd = unsafe {
        let ptr = doc.doc_ptr();
        !(*ptr).intSubset.is_null() || !(*ptr).extSubset.is_null()
    };
    if has_dtd {
        bail!("SAML response contains a DTD");
    }
    let root = doc
        .get_root_element()
        .ok_or_else(|| anyhow!("SAML response has no root element"))?;
    if !is(&root, NS_PROTOCOL, "Response") {
        bail!("SAML response root is not samlp:Response");
    }

    let mut ids: HashSet<String> = HashSet::new();
    let mut assertions = Vec::new();
    let mut signatures = Vec::new();

    let mut stack = vec![root.clone()];
    while let Some(node) = stack.pop() {
        for child in node.get_child_nodes() {
            match child.get_type() {
                Some(NodeType::ElementNode) => stack.push(child),
                Some(NodeType::CommentNode) => bail!("SAML response contains a comment"),
                Some(NodeType::PiNode) => {
                    bail!("SAML response contains a processing instruction")
                }
                Some(NodeType::EntityRefNode) | Some(NodeType::EntityNode) => {
                    bail!("SAML response contains an entity reference")
                }
                _ => {}
            }
        }

        // `ID` is what SAML uses; `xml:id` is an ID to libxml2 as well.
        // `get_properties` is keyed by local name, so `ID="a" x:ID="b"`
        // would show one of the two values: refuse such an element first.
        if id_attribute_count(&node) > 1 {
            bail!("SAML response has an element with more than one ID attribute");
        }
        for (name, value) in node.get_properties() {
            if (name == "ID" || name == "id") && !ids.insert(value.clone()) {
                bail!("SAML response contains the ID {value:?} more than once");
            }
        }

        if is(&node, NS_ASSERTION, "EncryptedAssertion") {
            bail!("encrypted SAML assertions are not supported");
        }
        if is(&node, NS_ASSERTION, "Assertion") {
            assertions.push(node.clone());
        }
        if is(&node, NS_DSIG, "Object") {
            bail!("SAML response signature carries a ds:Object");
        }
        if is(&node, NS_DSIG, "Signature") {
            signatures.push(node.clone());
        }
    }

    let assertion = match assertions.as_slice() {
        [one] => one.clone(),
        [] => bail!("SAML response contains no assertion"),
        _ => bail!("SAML response contains more than one assertion"),
    };
    if !assertion.get_parent().is_some_and(|p| same(&p, &root)) {
        bail!("SAML assertion is not a direct child of the response");
    }

    if signatures.is_empty() {
        bail!("SAML response is not signed");
    }
    for signature in &signatures {
        let parent = signature
            .get_parent()
            .ok_or_else(|| anyhow!("SAML signature has no parent"))?;
        if !same(&parent, &root) && !same(&parent, &assertion) {
            bail!("SAML signature is neither on the response nor on the assertion");
        }
        let parent_id = parent
            .get_attribute("ID")
            .ok_or_else(|| anyhow!("signed SAML element has no ID"))?;

        let signed_info: Vec<Node> = signature
            .get_child_elements()
            .into_iter()
            .filter(|n| is(n, NS_DSIG, "SignedInfo"))
            .collect();
        let [signed_info] = signed_info.as_slice() else {
            bail!("SAML signature must have exactly one SignedInfo");
        };
        let references: Vec<Node> = signed_info
            .get_child_elements()
            .into_iter()
            .filter(|n| is(n, NS_DSIG, "Reference"))
            .collect();
        let [reference] = references.as_slice() else {
            bail!("SAML signature must have exactly one Reference");
        };
        if reference.get_attribute("URI") != Some(format!("#{parent_id}")) {
            bail!("SAML signature does not reference the element it is in");
        }
    }

    Ok(())
}

/// Refuse an element with more than [`MAX_ATTRIBUTES`] attributes, in one pass
/// over the text.
///
/// XML allows no `<` inside a tag, not even in an attribute value, so a tag
/// that has one is refused. Every `<` therefore starts a tag here, and no quote
/// placed before it (in a comment or in CDATA, say) can hide the attributes
/// that follow it.
fn check_attribute_counts(xml: &str) -> Result<()> {
    let mut in_tag = false;
    let mut quote = None;
    let mut attributes = 0;
    for byte in xml.bytes() {
        match (byte, quote) {
            (b'<', _) if in_tag => bail!("SAML response has a `<` inside a tag"),
            (b'<', _) => {
                in_tag = true;
                attributes = 0;
            }
            _ if !in_tag => {}
            (_, Some(q)) => {
                if byte == q {
                    quote = None;
                }
            }
            (b'"' | b'\'', None) => quote = Some(byte),
            (b'>', None) => in_tag = false,
            (b'=', None) => {
                attributes += 1;
                if attributes > MAX_ATTRIBUTES {
                    bail!(
                        "SAML response has an element with more than {MAX_ATTRIBUTES} attributes"
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// How many attributes of `node` have the local name `ID` or `id`, whatever
/// their namespace.
fn id_attribute_count(node: &Node) -> usize {
    let mut count = 0;
    // SAFETY: `node` is a live element of a document that outlives this
    // call; its attribute list and their names are owned by libxml2 and only
    // read here.
    unsafe {
        let mut attr = (*node.node_ptr()).properties;
        while !attr.is_null() {
            let name = (*attr).name;
            if !name.is_null() {
                let name = std::ffi::CStr::from_ptr(name as *const std::ffi::c_char).to_bytes();
                if name == b"ID" || name == b"id" {
                    count += 1;
                }
            }
            attr = (*attr).next;
        }
    }
    count
}

/// Refuse input libxml2 would not read as UTF-8: NUL characters (an
/// autodetected UTF-16/UCS-4 document is valid UTF-8 with NULs) and an XML
/// declaration naming any other encoding.
fn check_utf8_only(xml: &str) -> Result<()> {
    if xml.contains('\0') {
        bail!("SAML response contains a NUL character (only the UTF-8 encoding is accepted)");
    }
    let Some(rest) = xml.trim_start_matches('\u{feff}').strip_prefix("<?xml") else {
        return Ok(());
    };
    let declaration = rest.split_once("?>").map_or(rest, |(d, _)| d);
    let Some((_, after)) = declaration.split_once("encoding") else {
        return Ok(());
    };
    let value = after
        .trim_start()
        .strip_prefix('=')
        .map(str::trim_start)
        .and_then(|v| {
            let quote = v.chars().next().filter(|q| *q == '"' || *q == '\'')?;
            v[1..].split_once(quote).map(|(value, _)| value)
        })
        .ok_or_else(|| anyhow!("SAML response has a malformed XML declaration"))?;
    if !value.eq_ignore_ascii_case("UTF-8") {
        bail!("SAML response declares the encoding {value:?}; only UTF-8 is accepted");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn element(attributes: usize) -> String {
        let attributes: String = (0..attributes).map(|i| format!(" a{i}=\"\"")).collect();
        format!("<r{attributes}/>")
    }

    #[test]
    fn an_element_with_too_many_attributes_is_refused() {
        assert!(check_attribute_counts(&element(MAX_ATTRIBUTES)).is_ok());
        let err = check_attribute_counts(&element(MAX_ATTRIBUTES + 1)).unwrap_err();
        assert!(err.to_string().contains("attributes"), "{err}");

        // The limit is per element, not for the document.
        let many = format!("<x>{}</x>", element(MAX_ATTRIBUTES).repeat(3));
        assert!(check_attribute_counts(&many).is_ok());
    }

    /// The check runs before the document is parsed.
    #[test]
    fn too_many_attributes_are_refused_by_the_structure_check() {
        let err = check_response_structure(&element(100_000)).unwrap_err();
        assert!(err.to_string().contains("attributes"), "{err}");
    }

    #[test]
    fn values_and_text_are_not_counted_as_attributes() {
        let equals = "=".repeat(MAX_ATTRIBUTES + 1);
        for xml in [
            format!("<r a=\"{equals}\"/>"),
            format!("<r a='\"{equals}>{equals}'/>"),
            format!("<r>{equals}\"'</r>"),
        ] {
            assert!(check_attribute_counts(&xml).is_ok(), "{xml}");
        }
    }

    /// A quote before the element must not hide its attributes.
    #[test]
    fn attributes_cannot_be_hidden_behind_a_quote() {
        let element = element(MAX_ATTRIBUTES + 1);
        for before in [
            "<x a=\"",
            "<!-- \" -->",
            "<![CDATA[ ' ]]>",
            "<?p \" ?>",
            "\"'",
        ] {
            let xml = format!("{before}{element}");
            assert!(check_attribute_counts(&xml).is_err(), "{before}");
        }
    }
}
