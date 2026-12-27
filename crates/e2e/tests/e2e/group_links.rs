//! Groups prepared for an invitation, and groups that follow an identity provider.
//! Those of directories are in `directory.rs`.

use axum::http::{Method, StatusCode};
use cyphrnex_client::protocol::{AccessChange, GroupLinks, OrganizationDetails, Role};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Browser, PASSWORD, Reply,
    company::{Company, Setting},
    server,
    teams::{Person, done, to_account, to_group},
};

const STAFF: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

/// An organization with a group that may read one record.
pub(crate) struct Team {
    pub(crate) alice: Person,
    pub(crate) organization: Uuid,
    pub(crate) group: Uuid,
}

impl Team {
    pub(crate) async fn new(app: &axum::Router) -> Self {
        let mut alice = Person::first(app).await;
        let organization = alice.create_organization("Example Ltd").await;
        let collection = alice.create_collection(organization, None, false).await;
        alice.write(collection, "Router").await;
        let group = Uuid::new_v4();
        let team = Self {
            organization,
            group,
            alice,
        };
        assert!(team.save(&[]).await.json::<AccessChange>().applied);
        let own = to_account(team.alice.vault.account(), true, true);
        let access = json!({"parent": null, "inherits": false, "confirmed": [],
            "grants": [own, to_group(group, false, false)]});
        done(&team.alice.set_access(collection, access).await);
        team
    }

    fn path(&self, rest: &str) -> String {
        format!("/api/organizations/{}/{rest}", self.organization)
    }

    /// Everything that others gain counts as seen.
    async fn save(&self, members: &[Uuid]) -> Reply {
        let path = self.path(&format!("groups/{}", self.group));
        let mut body = json!({"name": "Staff", "members": members, "confirmed": []});
        let reply = self.alice.call(Method::PUT, &path, &body).await;
        if !reply.status.is_success() {
            return reply;
        }
        let change: AccessChange = reply.json();
        if change.applied {
            return reply;
        }
        body["confirmed"] = json!(change.gained);
        self.alice.call(Method::PUT, &path, &body).await
    }

    pub(crate) async fn link(&self, provider: Uuid, external: &str, automatic: bool) -> Reply {
        let path = self.path(&format!("groups/{}/link", self.group));
        let body = json!({"provider": provider, "external": external, "automatic": automatic});
        self.alice.call(Method::PUT, &path, &body).await
    }

    pub(crate) async fn unlink(&self) -> Reply {
        let path = self.path(&format!("groups/{}/link", self.group));
        self.alice.call(Method::DELETE, &path, &json!(null)).await
    }

    pub(crate) async fn links(&self) -> GroupLinks {
        self.alice.get(&self.path("group-links")).await.json()
    }

    pub(crate) async fn details(&self) -> OrganizationDetails {
        let path = format!("/api/organizations/{}", self.organization);
        self.alice.get(&path).await.json()
    }

    pub(crate) async fn members(&self) -> Vec<Uuid> {
        self.details().await.groups[0].members.clone()
    }

    /// What somebody can read once everybody did their part.
    pub(crate) async fn titles_of(&mut self, person: &mut Person) -> Vec<String> {
        self.alice.sync().await;
        person.sync().await;
        person.titles()
    }

    /// Whether the log says who joined or left through a provider.
    pub(crate) async fn events(&self, kind: &str) -> usize {
        let path = self.path(&format!("events?kind={kind}"));
        let events: Value = self.alice.get(&path).await.json();
        let events = events["events"].as_array().unwrap();
        assert!(events.iter().all(|event| event["actor"] == ""));
        events.len()
    }
}

/// Signs in again after the provider said this.
async fn return_with(setting: &Setting, person: &mut Person, email: &str, claims: Value) {
    let mut claims = claims;
    claims["email"] = json!(email);
    claims["sub"] = json!(format!("subject of {email}"));
    assert!(setting.visit(&person.browser, &claims).await);
    person.vault = person.browser.sign_in(email, PASSWORD).await.unwrap();
}

const BOB: &str = "bob@example.com";

#[sqlx::test(migrator = "MIGRATOR")]
async fn an_invitation_leads_into_groups(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut team = Team::new(&app).await;
    let invite = async |team: &Team, email: &str, groups: Value| {
        let new = team
            .alice
            .vault
            .invite(team.organization, email, Role::Member);
        let new = new.unwrap();
        let mut body = serde_json::to_value(&new.message).unwrap();
        body["groups"] = groups;
        let reply = team
            .alice
            .call(Method::POST, &team.path("invitations"), &body)
            .await;
        (reply, new)
    };
    // Only groups that exist here.
    let other = team.alice.create_organization("Other").await;
    let foreign = Uuid::new_v4();
    let path = format!("/api/organizations/{other}/groups/{foreign}");
    let body = json!({"name": "Foreign", "members": [], "confirmed": []});
    done(&team.alice.call(Method::PUT, &path, &body).await);
    for wrong in [foreign, Uuid::new_v4()] {
        let (reply, _) = invite(&team, BOB, json!([team.group, wrong])).await;
        reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    assert!(team.details().await.invitations.is_empty());

    let (reply, new) = invite(&team, BOB, json!([team.group, team.group])).await;
    done(&reply);
    assert_eq!(team.details().await.invitations[0].groups, [team.group]);
    let link = cyphrnex_client::ExposeSecret::expose_secret(&new.link).to_owned();
    let invitation = cyphrnex_client::Invitation::parse(&link).unwrap();
    let mut browser = Browser::new(&app);
    let code = invitation.registration_code();
    browser.register_with(BOB, &code, PASSWORD).await;
    let vault = browser.sign_in(BOB, PASSWORD).await.unwrap();
    let mut bob = Person { browser, vault };
    bob.accept(&invitation).await;
    // Not before the client of an administrator has checked the keys.
    assert!(team.members().await.is_empty());
    assert_eq!(team.titles_of(&mut bob).await, ["Router"]);
    assert_eq!(team.members().await, [bob.vault.account()]);

    // Without a group, a new member sees nothing at all, not even that a collection exists.
    let mut carol = team
        .alice
        .add(team.organization, "carol@example.com", Role::Member)
        .await;
    assert_eq!(team.titles_of(&mut carol).await, Vec::<String>::new());
    assert_eq!(carol.vault.collections().len(), 1);
    let path = format!("/api/organizations/{}", team.organization);
    let reply = carol.get(&path).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_provider_suggests_people_and_takes_them_out(pool: PgPool) {
    let setting = Setting::new(pool).await;
    let mut team = Team::new(&setting.app).await;
    let mut bob = team.alice.add(team.organization, BOB, Role::Member).await;
    let account = bob.vault.account();
    // Written in capitals, which means the same.
    done(
        &team
            .link(setting.provider, &STAFF.to_uppercase(), false)
            .await,
    );
    assert!(team.links().await.links[0].people.is_empty());

    // Silence means nothing as long as the provider never named a group.
    return_with(&setting, &mut bob, BOB, json!({})).await;
    assert!(team.links().await.links[0].people.is_empty());

    // Named, but only suggested.
    return_with(&setting, &mut bob, BOB, json!({"groups": ["other", STAFF]})).await;
    let link = team.links().await.links.remove(0);
    let person = &link.people[0];
    assert_eq!(
        (person.account, person.belongs, person.joined, link.paused),
        (account, true, true, false)
    );
    assert_eq!(team.titles_of(&mut bob).await, Vec::<String>::new());
    assert_eq!(team.save(&[account]).await.status, StatusCode::OK);
    assert_eq!(team.titles_of(&mut bob).await, ["Router"]);

    // None of these is a statement about the group.
    for unclear in [
        json!({"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {}}}),
        json!({"groups": ["other"], "_claim_names": {"groups": "src1"}}),
        json!({"hasgroups": true}),
        json!({"groups": "other"}),
        json!({"groups": [7]}),
        json!({"groups": {"name": "other"}}),
    ] {
        return_with(&setting, &mut bob, BOB, unclear.clone()).await;
        assert_eq!(team.members().await, [account], "{unclear}");
    }

    // Leaves at once, without a question.
    return_with(&setting, &mut bob, BOB, json!({"groups": ["other"]})).await;
    assert!(team.members().await.is_empty());
    assert_eq!(team.titles_of(&mut bob).await, Vec::<String>::new());
    assert_eq!(team.events("groupLeft").await, 1);
    // By hand, nobody can overrule the provider.
    let reply = team.save(&[account]).await;
    reply.fails(StatusCode::CONFLICT, "groupLinked");

    // A provider that names groups and says nothing means none.
    return_with(&setting, &mut bob, BOB, json!({"groups": [STAFF]})).await;
    done(&team.save(&[account]).await);
    return_with(&setting, &mut bob, BOB, json!({})).await;
    assert!(team.members().await.is_empty());
}

/// Makes somebody an administrator who links the group again.
async fn carol_links(carol: &Person, team: &Team, provider: Uuid) -> Reply {
    let member = team.path(&format!("members/{}", carol.vault.account()));
    let mut body = json!({"role": "administrator", "suspended": false, "confirmed": []});
    let reply = team.alice.call(Method::PUT, &member, &body).await;
    let change: AccessChange = reply.json();
    if !change.applied {
        body["confirmed"] = json!(change.gained);
        done(&team.alice.call(Method::PUT, &member, &body).await);
    }
    let path = team.path(&format!("groups/{}/link", team.group));
    let body = json!({"provider": provider, "external": STAFF, "automatic": true});
    carol.call(Method::PUT, &path, &body).await
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn people_join_without_a_question_only_where_that_is_allowed(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let mut team = Team::new(&setting.app).await;
    let mut bob = team.alice.add(team.organization, BOB, Role::Member).await;
    let account = bob.vault.account();
    done(&team.link(setting.provider, STAFF, true).await);

    // Somebody of the company who does not belong to the organization gets nothing.
    let mut eve = Browser::new(&setting.app);
    eve.register("eve@example.com", PASSWORD).await;
    let vault = eve.sign_in("eve@example.com", PASSWORD).await.unwrap();
    let mut eve = Person {
        browser: eve,
        vault,
    };
    let staff = || json!({"groups": [STAFF]});
    return_with(&setting, &mut eve, "eve@example.com", staff()).await;
    assert!(team.members().await.is_empty());
    let people = team.links().await.links.remove(0).people;
    assert_eq!((people.len(), people[0].joined), (1, false));

    return_with(&setting, &mut bob, BOB, staff()).await;
    assert_eq!(team.members().await, [account]);
    assert_eq!(team.titles_of(&mut bob).await, ["Router"]);
    assert_eq!(team.events("groupJoined").await, 1);
    // Taken out by hand, he would be back soon. So that is refused instead.
    let reply = team.save(&[]).await;
    reply.fails(StatusCode::CONFLICT, "groupLinked");

    // The link is only as good as the rights of whoever made it.
    let mut carol = team
        .alice
        .add(team.organization, "carol@example.com", Role::Administrator)
        .await;
    let path = team.path(&format!("groups/{}/link", team.group));
    let body = json!({"provider": setting.provider, "external": STAFF, "automatic": true});
    done(&carol.call(Method::PUT, &path, &body).await);
    // The addresses of people outside the organization are not for everybody who can link.
    let named = async |person: &Person| -> Vec<String> {
        let links: GroupLinks = person.get(&team.path("group-links")).await.json();
        let people = links.links[0].people.iter();
        people.map(|person| person.email.clone()).collect()
    };
    assert_eq!(named(&carol).await, [BOB]);
    return_with(&setting, &mut carol, "carol@example.com", staff()).await;
    // Whoever belongs to that company as well, or manages the server, sees them.
    let everybody = named(&carol).await;
    assert!(
        everybody.contains(&"eve@example.com".to_owned()),
        "{everybody:?}"
    );
    assert_eq!(named(&team.alice).await, everybody);
    // Nobody gives themselves access, not even through a link.
    assert_eq!(team.members().await, [account], "carol made the link");
    let member = team.path(&format!("members/{}", carol.vault.account()));
    let body = json!({"role": "member", "suspended": false, "confirmed": []});
    done(&team.alice.call(Method::PUT, &member, &body).await);
    assert!(team.links().await.links[0].paused);
    let mut dave = team
        .alice
        .add(team.organization, "dave@example.com", Role::Member)
        .await;
    return_with(&setting, &mut dave, "dave@example.com", staff()).await;
    assert_eq!(team.members().await, [account]);
    // Another administrator takes over, and everybody who waited joins.
    done(&team.link(setting.provider, STAFF, true).await);
    let members = team.members().await;
    assert_eq!(members.len(), 3);
    assert!(members.contains(&carol.vault.account()));

    // Whoever made the link never joins through it, and can be taken out by hand.
    done(&carol_links(&carol, &team, setting.provider).await);
    let without: Vec<_> = members
        .iter()
        .copied()
        .filter(|&member| member != carol.vault.account())
        .collect();
    let reply = team.save(&without).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.error());
    assert_eq!(team.members().await.len(), 2);

    // Another provider under the same name knows nothing about these groups.
    let other = Company::open().await;
    let reply = setting.configure(&json!({"issuer": other.issuer})).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(team.links().await.links.is_empty());
    assert_eq!(team.members().await.len(), 2);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn an_invitation_does_not_overrule_the_provider(pool: PgPool) {
    let setting = Setting::new(pool).await;
    let team = Team::new(&setting.app).await;
    done(&team.link(setting.provider, STAFF, true).await);
    let email = "eve@example.com";
    let mut browser = Browser::new(&setting.app);
    browser.register(email, PASSWORD).await;
    let vault = browser.sign_in(email, PASSWORD).await.unwrap();
    let mut eve = Person { browser, vault };
    return_with(&setting, &mut eve, email, json!({"groups": ["other"]})).await;

    let new = team
        .alice
        .vault
        .invite(team.organization, email, Role::Member);
    let new = new.unwrap();
    let mut body = serde_json::to_value(&new.message).unwrap();
    body["groups"] = json!([team.group]);
    done(
        &team
            .alice
            .call(Method::POST, &team.path("invitations"), &body)
            .await,
    );
    let link = cyphrnex_client::ExposeSecret::expose_secret(&new.link).to_owned();
    eve.accept(&cyphrnex_client::Invitation::parse(&link).unwrap())
        .await;
    let mut team = team;
    assert_eq!(team.titles_of(&mut eve).await, Vec::<String>::new());
    assert!(team.members().await.is_empty());
    let people = team.links().await.links.remove(0).people;
    assert_eq!((people.len(), people[0].joined), (1, true));
}
