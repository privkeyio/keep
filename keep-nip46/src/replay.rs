// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

// Keeps a request from being served twice within a run.
//
// The relay pool drops repeats too, but it forgets the oldest id it has seen to
// make room, so a relay could flood it with other events and then send an old
// request again. Here, forgetting a request also refuses every request dated as
// early as it was, so a flood cannot bring one back.
//
// That cutoff follows dates the sender picks, up to the allowed clock skew
// ahead. So each connected app has its own, which only its own requests move,
// and all other keys share one: a flood from strangers can hold up new connects
// but not an app already being served.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use nostr_sdk::prelude::{Event, EventId, PublicKey, Timestamp};

use crate::permissions::PermissionManager;

const MAX_PER_APP: usize = 2_000;
const MAX_STRANGERS: usize = 10_000;
// More than can be connected at once, since apps come and go, so there is always
// a disconnected one to forget.
const MAX_APPS: usize = 256;
const _: () = assert!(MAX_APPS > PermissionManager::MAX_CONNECTED_APPS);

#[derive(Debug, PartialEq)]
pub(crate) enum Seen {
    New,
    Repeat,
    // Dated too early to tell whether it was served and since forgotten.
    Forgotten,
}

struct Window {
    since: Timestamp,
    capacity: usize,
    seen: BTreeMap<(Timestamp, EventId), PublicKey>,
}

impl Window {
    fn new(since: Timestamp, capacity: usize) -> Self {
        Self {
            since,
            capacity,
            seen: BTreeMap::new(),
        }
    }

    fn record(&mut self, event: &Event) -> Seen {
        if event.created_at < self.since {
            return Seen::Forgotten;
        }
        if self.seen.contains_key(&(event.created_at, event.id)) {
            return Seen::Repeat;
        }
        self.remember((event.created_at, event.id), event.pubkey);
        Seen::New
    }

    fn remember(&mut self, request: (Timestamp, EventId), app: PublicKey) {
        self.seen.insert(request, app);
        if self.seen.len() > self.capacity {
            if let Some(((oldest, _), _)) = self.seen.pop_first() {
                self.since = self.since.max(after(oldest));
            }
        }
    }

    // Later than every request recorded here.
    fn end(&self) -> Timestamp {
        self.seen
            .last_key_value()
            .map_or(self.since, |((newest, _), _)| after(*newest))
    }
}

fn after(date: Timestamp) -> Timestamp {
    date + Duration::from_secs(1)
}

pub(crate) struct ServedRequests {
    apps: HashMap<PublicKey, Window>,
    strangers: Window,
    max_per_app: usize,
    max_apps: usize,
}

impl ServedRequests {
    pub(crate) fn new(since: Timestamp) -> Self {
        Self::with_limits(since, MAX_PER_APP, MAX_STRANGERS, MAX_APPS)
    }

    fn with_limits(
        since: Timestamp,
        max_per_app: usize,
        max_strangers: usize,
        max_apps: usize,
    ) -> Self {
        Self {
            apps: HashMap::new(),
            strangers: Window::new(since, max_strangers),
            max_per_app,
            max_apps,
        }
    }

    // Records `event`, whose signature the caller has checked, and says
    // whether it may be served. `connected` is every connected app.
    pub(crate) fn record(&mut self, event: &Event, connected: &HashSet<PublicKey>) -> Seen {
        let app = event.pubkey;
        if let Some(window) = self.apps.get_mut(&app) {
            return window.record(event);
        }
        if !connected.contains(&app) {
            return self.strangers.record(event);
        }
        // Starts at the strangers' cutoff, as requests from before it may have
        // been served and forgotten there, and takes over what is remembered
        // there of this app, its connect among them.
        let mut window = Window::new(self.strangers.since, self.max_per_app);
        self.strangers.seen.retain(|request, from| {
            if *from == app {
                window.remember(*request, app);
            }
            *from != app
        });
        let seen = window.record(event);
        // Only now, so that the cutoff it raises does not fall on this app.
        if self.apps.len() >= self.max_apps {
            self.forget_an_app(connected);
        }
        self.apps.insert(app, window);
        seen
    }

    // The idlest disconnected app, or the idlest of all if none is.
    fn forget_an_app(&mut self, connected: &HashSet<PublicKey>) {
        let idlest = self
            .apps
            .iter()
            .map(|(app, window)| (connected.contains(app), window.end(), *app))
            .min();
        if let Some((_, end, app)) = idlest {
            self.apps.remove(&app);
            self.strangers.since = self.strangers.since.max(end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::prelude::{EventBuilder, Keys, Kind};

    const START: u64 = 1_800_000_000;

    fn at(keys: &Keys, secs: u64, content: &str) -> Event {
        EventBuilder::new(Kind::NostrConnect, content)
            .custom_created_at(Timestamp::from_secs(START + secs))
            .sign_with_keys(keys)
            .unwrap()
    }

    fn record(served: &mut ServedRequests, event: &Event, connected: bool) -> Seen {
        served.record(
            event,
            &connected.then_some(event.pubkey).into_iter().collect(),
        )
    }

    fn requests(per_app: usize, strangers: usize, apps: usize) -> ServedRequests {
        ServedRequests::with_limits(Timestamp::from_secs(START), per_app, strangers, apps)
    }

    #[test]
    fn a_request_is_served_once_even_after_it_is_forgotten() {
        for connected in [true, false] {
            let keys = Keys::generate();
            let mut served = requests(2, 2, 2);
            let first = at(&keys, 10, "first");
            // Another request from the same second is not a repeat.
            let second = at(&keys, 10, "second");
            assert_eq!(record(&mut served, &first, connected), Seen::New);
            assert_eq!(record(&mut served, &first, connected), Seen::Repeat);
            assert_eq!(record(&mut served, &second, connected), Seen::New);
            assert_eq!(record(&mut served, &second, connected), Seen::Repeat);

            for secs in 20..25 {
                assert_eq!(
                    record(&mut served, &at(&keys, secs, ""), connected),
                    Seen::New
                );
                assert_eq!(record(&mut served, &first, connected), Seen::Forgotten);
                assert_eq!(record(&mut served, &second, connected), Seen::Forgotten);
            }

            // Older than all that is remembered, so forgotten again at once.
            let mut served = requests(2, 2, 2);
            for secs in [20, 21] {
                assert_eq!(
                    record(&mut served, &at(&keys, secs, ""), connected),
                    Seen::New
                );
            }
            let late = at(&keys, 15, "late");
            assert_eq!(record(&mut served, &late, connected), Seen::New);
            assert_eq!(record(&mut served, &late, connected), Seen::Forgotten);
        }
    }

    #[test]
    fn a_flood_dated_ahead_does_not_hold_up_a_connected_app() {
        let app = Keys::generate();
        let other_app = Keys::generate();
        let mut served = requests(2, 2, 2);
        assert_eq!(record(&mut served, &at(&app, 0, ""), true), Seen::New);

        for n in 0..10 {
            let stranger = Keys::generate();
            record(&mut served, &at(&stranger, 120, ""), false);
            record(&mut served, &at(&other_app, 120, &n.to_string()), true);
        }
        assert_eq!(
            record(&mut served, &at(&Keys::generate(), 1, ""), false),
            Seen::Forgotten
        );
        assert_eq!(record(&mut served, &at(&app, 1, ""), true), Seen::New);
    }

    #[test]
    fn a_connect_is_not_served_again_once_the_app_is_connected() {
        let app = Keys::generate();
        let connect = at(&app, 10, "connect");

        let mut served = requests(2, 2, 2);
        assert_eq!(record(&mut served, &connect, false), Seen::New);
        assert_eq!(record(&mut served, &connect, true), Seen::Repeat);
        assert_eq!(record(&mut served, &at(&app, 11, ""), true), Seen::New);
        for secs in 20..23 {
            record(&mut served, &at(&Keys::generate(), secs, ""), false);
        }
        assert_eq!(record(&mut served, &connect, true), Seen::Repeat);

        // Also when strangers pushed it out before the app's next request.
        let mut served = requests(2, 2, 2);
        assert_eq!(record(&mut served, &connect, false), Seen::New);
        for secs in 20..23 {
            record(&mut served, &at(&Keys::generate(), secs, ""), false);
        }
        assert_eq!(record(&mut served, &connect, true), Seen::Forgotten);
    }

    #[test]
    fn an_app_dropped_to_make_room_cannot_have_its_requests_served_again() {
        let apps = [Keys::generate(), Keys::generate(), Keys::generate()];
        let mut served = requests(2, 2, 2);
        for (keys, secs) in apps.iter().zip([10, 20, 30]) {
            for secs in [secs, secs + 1] {
                assert_eq!(record(&mut served, &at(keys, secs, ""), true), Seen::New);
            }
        }
        assert_eq!(served.apps.len(), 2);
        assert!(!served.apps.contains_key(&apps[0].public_key()));
        for connected in [false, true] {
            for secs in [10, 11] {
                let replay = at(&apps[0], secs, "");
                assert_eq!(record(&mut served, &replay, connected), Seen::Forgotten);
            }
        }
    }

    #[test]
    fn making_room_for_an_app_does_not_hold_it_up() {
        let app = Keys::generate();
        let mut served = requests(2, 2, 2);
        for _ in 0..2 {
            record(&mut served, &at(&Keys::generate(), 120, ""), true);
        }
        assert_eq!(record(&mut served, &at(&app, 1, ""), true), Seen::New);
        assert_eq!(record(&mut served, &at(&app, 2, ""), true), Seen::New);
    }

    #[test]
    fn a_connected_app_is_not_dropped_to_make_room() {
        let (idle, revoked, new) = (Keys::generate(), Keys::generate(), Keys::generate());
        let mut served = requests(2, 2, 2);
        assert_eq!(record(&mut served, &at(&idle, 1, ""), true), Seen::New);
        assert_eq!(record(&mut served, &at(&revoked, 2, ""), true), Seen::New);
        let connected = HashSet::from([idle.public_key(), new.public_key()]);
        assert_eq!(served.record(&at(&new, 3, ""), &connected), Seen::New);
        for n in 0..5 {
            let flood = at(&Keys::generate(), 120, &n.to_string());
            served.record(&flood, &connected);
        }
        assert_eq!(served.record(&at(&idle, 4, ""), &connected), Seen::New);
    }

    // Revoking an app leaves its requests remembered.
    #[test]
    fn a_revoked_apps_requests_are_still_repeats() {
        let app = Keys::generate();
        let mut served = requests(2, 2, 2);
        let request = at(&app, 10, "");
        assert_eq!(record(&mut served, &request, true), Seen::New);
        assert_eq!(record(&mut served, &request, false), Seen::Repeat);
    }
}
