//! The event stream a subscriber reads, shared by local IPC subscriptions
//! and in-process `Node::subscribe` callers.

use meshmsg_protocol::{Event, EventSource};
use std::collections::VecDeque;
use tokio::sync::broadcast;

/// A live view of a node's events.
///
/// Yields `Connected`, then `PeersSnapshot`, then every event published
/// after that snapshot was taken. A subscriber that falls too far behind
/// receives `Event::Lagged` with `EventSource::Local` and the number of
/// events it missed, then continues with the oldest retained event. Local IPC
/// subscriptions are served from this same type.
pub struct Subscription {
    startup: VecDeque<Event>,
    events: broadcast::Receiver<Event>,
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription").finish_non_exhaustive()
    }
}

impl Subscription {
    pub(crate) fn new(
        connected: Event,
        startup_peers: Option<Event>,
        events: broadcast::Receiver<Event>,
    ) -> Self {
        Self {
            startup: [Some(connected), startup_peers]
                .into_iter()
                .flatten()
                .collect(),
            events,
        }
    }

    /// The next startup event, without waiting for live events.
    pub(crate) fn next_startup(&mut self) -> Option<Event> {
        self.startup.pop_front()
    }

    /// The next event, or `None` once the node has stopped and every event
    /// has been delivered. Cancel-safe.
    pub async fn next(&mut self) -> Option<Event> {
        if let Some(event) = self.next_startup() {
            return Some(event);
        }
        match self.events.recv().await {
            Ok(event) => Some(event),
            Err(broadcast::error::RecvError::Lagged(dropped)) => Some(Event::Lagged {
                source: EventSource::Local,
                dropped,
            }),
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn subscription_yields_startup_events_then_live_events_and_reports_lag() {
        let connected = Event::Connected(meshmsg_protocol::Connected {
            peer: "2".repeat(64).parse().unwrap(),
            endpoint_online: true,
            topic_joined: false,
            alias: None,
        });
        let live = |revision| {
            Event::PeerDiscovered(meshmsg_protocol::PeerTransition {
                directory_epoch: "4".repeat(32).parse().unwrap(),
                directory_revision: revision,
                peer: meshmsg_protocol::RemotePeer {
                    public_key: "3".repeat(64).parse().unwrap(),
                    alias: None,
                    last_seen_ms: 1,
                    expires_at_ms: 2,
                },
            })
        };
        let (events, receiver) = broadcast::channel(1);
        let mut subscription = Subscription::new(connected.clone(), Some(live(0)), receiver);
        events.send(live(1)).unwrap();
        events.send(live(2)).unwrap();

        assert_eq!(subscription.next().await, Some(connected));
        assert_eq!(subscription.next().await, Some(live(0)));
        assert_eq!(
            subscription.next().await,
            Some(Event::Lagged {
                source: EventSource::Local,
                dropped: 1
            })
        );
        assert_eq!(subscription.next().await, Some(live(2)));
        drop(events);
        assert_eq!(subscription.next().await, None);
    }
}
