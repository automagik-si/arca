//! The owner's other pages (`approval.pages`): the kernel's own passkeys approve from them, and nothing that changes who owns
//! or enters the kernel does.

use crate::common;
use crate::webauthn;

use arca_approval::{
    ARCA_NAMESPACE, ApprovalRefusal, FileSignCounts, ForeignPasskeys, PASSKEY_COUNTS_FILE,
    PasskeyVerifier, SignatureVerifier, parse_passkeys,
};
use common::{Scratch, write_mode};
use webauthn::{Assert, SoftPasskey};

const PAGE: &str = "https://void.localhost:7743";

fn statement(action: &str) -> Vec<u8> {
    let target = match action {
        "passkey_add" | "passkey_remove" => format!("passkey-{}", "a".repeat(64)),
        _ => "act-0123456789ab".to_string(),
    };
    format!(
        r#"{{"action":"{action}","expiresAt":"2026-07-01T12:10:00.000Z","host":"box1","issuedAt":"2026-07-01T12:00:00.000Z","nonce":"{}","paramsDigest":"{}","target":"{target}"}}"#,
        "0".repeat(32),
        "b".repeat(64),
    )
    .into_bytes()
}

fn from_page(owner: &SoftPasskey, statement: &[u8], origin: &str) -> Vec<u8> {
    let mut assert = Assert::over(ARCA_NAMESPACE, statement);
    assert.origin = Some(origin.to_string());
    owner.assert(&assert)
}

fn verifier(scratch: &Scratch, own: &[&SoftPasskey]) -> PasskeyVerifier {
    let text: String = own
        .iter()
        .map(|key| format!("{}\n", key.line(ARCA_NAMESPACE)))
        .collect();
    PasskeyVerifier::new(
        parse_passkeys(text.as_bytes()).expect("the lines"),
        FileSignCounts::open(&scratch.path(PASSKEY_COUNTS_FILE)).expect("counts"),
    )
}

#[test]
fn an_own_passkey_approves_from_a_listed_page_and_from_no_other() {
    let scratch = Scratch::new("pages-listed");
    let owner = SoftPasskey::from_seed(1);
    let create = statement("service_create");
    let proof = from_page(&owner, &create, PAGE);
    assert_eq!(
        verifier(&scratch, &[&owner]).verify(ARCA_NAMESPACE, &create, &proof),
        Err(ApprovalRefusal::WrongOrigin),
        "without the setting nothing changes"
    );

    let listed = verifier(&scratch, &[&owner]).with_pages(vec![PAGE.to_string()]);
    let approved = Ok(format!("passkey:{}", owner.fingerprint()));
    assert_eq!(listed.peek(ARCA_NAMESPACE, &create, &proof), approved);
    assert_eq!(listed.verify(ARCA_NAMESPACE, &create, &proof), approved);
    let own_page = owner.assert(&Assert::over(ARCA_NAMESPACE, &create));
    assert_eq!(
        listed.verify(ARCA_NAMESPACE, &create, &own_page),
        approved,
        "the kernel's own page keeps working"
    );
    for other in [
        "https://void.localhost",
        "https://void.localhost:7744",
        "http://void.localhost:7743",
        "https://evil.example",
    ] {
        assert_eq!(
            listed.verify(ARCA_NAMESPACE, &create, &from_page(&owner, &create, other)),
            Err(ApprovalRefusal::WrongOrigin),
            "{other}"
        );
    }
    let mut framed = Assert::over(ARCA_NAMESPACE, &create);
    framed.origin = Some(PAGE.to_string());
    framed.top_origin = Some("https://evil.example".to_string());
    assert_eq!(
        listed.verify(ARCA_NAMESPACE, &create, &owner.assert(&framed)),
        Err(ApprovalRefusal::WrongOrigin)
    );
    let mut other_rp = Assert::over(ARCA_NAMESPACE, &create);
    other_rp.origin = Some(PAGE.to_string());
    other_rp.rp_id = Some("void.localhost".to_string());
    assert_eq!(
        listed.verify(ARCA_NAMESPACE, &create, &owner.assert(&other_rp)),
        Err(ApprovalRefusal::WrongRp),
        "the passkey still belongs to the kernel's own host"
    );
    assert_eq!(
        listed.verify(
            ARCA_NAMESPACE,
            &create,
            &from_page(&SoftPasskey::from_seed(2), &create, PAGE)
        ),
        Err(ApprovalRefusal::BadSignature),
        "a page brings no passkey of its own"
    );
}

#[test]
fn who_owns_or_enters_the_kernel_is_decided_on_its_own_page_alone() {
    let scratch = Scratch::new("pages-owner");
    let owner = SoftPasskey::from_seed(1);
    let listed = verifier(&scratch, &[&owner]).with_pages(vec![PAGE.to_string()]);
    for action in [
        "passkey_add",
        "passkey_remove",
        "peer_keys_set",
        "mcp_authorize",
        "enroll",
        "reach_sign_in",
        "github_link",
        "os_update_apply",
        "publish",
        "spend",
    ] {
        let asked = statement(action);
        assert_eq!(
            listed.verify(ARCA_NAMESPACE, &asked, &from_page(&owner, &asked, PAGE)),
            Err(ApprovalRefusal::WrongOrigin),
            "{action}"
        );
    }
    // An approval that is not of a waiting card is one its asker spends: `delete` of a named thing, also when its name looks
    // like a card's id.
    for (action, target) in [
        ("delete", "web"),
        ("delete", "act-web"),
        ("delete", "act-0123456789ab"),
        ("delete", "plan-b"),
        ("instance_restart", "act-web"),
        ("service_create", "web"),
        ("service_create", "act-web"),
        ("service_create", "act-0123456789abc"),
    ] {
        let direct = String::from_utf8(statement(action))
            .expect("text")
            .replace("act-0123456789ab", target)
            .into_bytes();
        let from_void = from_page(&owner, &direct, PAGE);
        assert!(!listed.from_page(&direct, &from_void), "{action} {target}");
        assert_eq!(
            listed.verify(ARCA_NAMESPACE, &direct, &from_void),
            Err(ApprovalRefusal::WrongOrigin),
            "{action} {target}"
        );
    }
    let plan = String::from_utf8(statement("delete"))
        .expect("text")
        .replace("act-0123456789ab", &format!("plan-{}", "c".repeat(64)))
        .into_bytes();
    let from_void = from_page(&owner, &plan, PAGE);
    assert!(listed.from_page(&plan, &from_void));
    assert!(
        !listed.from_page(&plan, &owner.assert(&Assert::over(ARCA_NAMESPACE, &plan))),
        "the kernel's own page is not another page"
    );
    assert!(listed.verify(ARCA_NAMESPACE, &plan, &from_void).is_ok());
    let create = statement("service_create");
    assert_eq!(
        listed.verify_own(ARCA_NAMESPACE, &create, &from_page(&owner, &create, PAGE)),
        Err(ApprovalRefusal::WrongOrigin),
        "the sign-in check never takes a page"
    );
    let unread = b"{\"action\":\"service_create\"}";
    assert_eq!(
        listed.verify(ARCA_NAMESPACE, unread, &from_page(&owner, unread, PAGE)),
        Err(ApprovalRefusal::WrongOrigin),
        "a statement that cannot be read is not one a page may approve"
    );
}

#[test]
fn a_passkey_trusted_from_another_kernel_does_not_answer_from_this_kernels_pages() {
    let scratch = Scratch::new("pages-foreign");
    let (owner, guest) = (SoftPasskey::from_seed(1), SoftPasskey::from_seed(3));
    let path = scratch.path("alpha-passkeys");
    write_mode(
        &path,
        format!("{}\n", guest.line(ARCA_NAMESPACE)).as_bytes(),
        0o600,
    );
    let listed = verifier(&scratch, &[&owner])
        .with_foreign(ForeignPasskeys::new(
            vec![path],
            vec![webauthn::ORIGIN.to_string()],
        ))
        .with_pages(vec![PAGE.to_string()]);
    let create = statement("service_create");
    let proof = guest.assert(&Assert::over(ARCA_NAMESPACE, &create));
    assert!(listed.verify(ARCA_NAMESPACE, &create, &proof).is_ok());
    assert_eq!(
        listed.verify(ARCA_NAMESPACE, &create, &from_page(&guest, &create, PAGE)),
        Err(ApprovalRefusal::WrongOrigin)
    );
}
