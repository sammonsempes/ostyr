use crate::types::{TestError, TestResult};
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open, open_channel, seal, Channel, Message, Outgoing, Role};
use remote_shell::claim_model::SecretStore;
use remote_shell::frames::{on_clock, on_nats, start};
use remote_shell::frames_model::{AgentItem, Closed, FrameSession, Identity, NatsMessage, Step, KIND_ATTACHED, KIND_FRAME, KIND_TAKEN};
use remote_shell::secret_store::{keep_secret, reserve_secret};
use remote_shell::session::CloseReason;


pub const NOW: u64 = 1_800_000_000;


pub const TENANT: &str = "acme";


pub const AGENT: &str = "pc-1";


pub const SESSION: &str = "s-0001";


pub const OTHER_SESSION: &str = "s-0002";


pub const FILL_BYTE: u8 = 0x5a;


pub const COLS: u16 = 80;


pub const ROWS: u16 = 24;


pub const TOO_BIG_SIDE: u16 = 1001;


pub const MAX_SIDE: u16 = 1000;


pub const TWO: usize = 2;


pub const THREE: u64 = 3;


pub const FIVE: u64 = 5;


pub const TEN: u64 = 10;


pub const PRIME: usize = 251;


pub const GATEWAY_DEAD_BYTE: u8 = 3;


pub const EXTRA_BYTES: &[u8] = &[1, 1];


pub struct Rig {
    pub session: FrameSession,
    pub store: SecretStore,
    pub agent: Channel,
}


pub fn fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_BYTE);
    Ok(())
}


pub fn identity() -> Identity {
    Identity {
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session_id: SESSION.to_owned(),
    }
}


pub fn keep(store: &SecretStore, tenant: &str, session: &str, now: u64) -> TestResult {
    reserve_secret(store, tenant, session, now)?;
    keep_secret(store, tenant, session, new_shell_secret(fill)?, now);
    Ok(())
}


pub fn agent_channel(session: &str) -> Result<Channel, TestError> {
    Ok(open_channel(new_shell_secret(fill)?, Role::Agent, TENANT, AGENT, session)?)
}


pub fn waiting() -> Result<Rig, TestError> {
    let store = SecretStore::default();
    keep(&store, TENANT, SESSION, NOW)?;
    Ok(Rig {
        session: start(identity(), NOW),
        store,
        agent: agent_channel(SESSION)?,
    })
}


pub fn plain(payload: &[u8]) -> NatsMessage<'_> {
    NatsMessage { payload, flagged: false }
}


pub fn live() -> Result<(Rig, Step), TestError> {
    let mut rig = waiting()?;
    let step = on_nats(&mut rig.session, &rig.store, NOW, &plain(&[KIND_ATTACHED]));
    Ok((rig, step))
}


/// The gateway handed one message of the platform to the agent's side.
pub fn receipt(rig: &mut Rig, now: u64) -> Step {
    on_nats(&mut rig.session, &rig.store, now, &plain(&[KIND_TAKEN]))
}


/// A live session whose first tick the gateway handed over at once.
pub fn settled() -> Result<Rig, TestError> {
    let (mut rig, _first) = live()?;
    assert!(is_quiet(&receipt(&mut rig, NOW)));
    Ok(rig)
}


pub fn from_agent(agent: &mut Channel, outgoing: &Outgoing) -> Result<Vec<u8>, TestError> {
    let mut message = vec![KIND_FRAME];
    message.extend_from_slice(&seal(&mut agent.send, outgoing)?);
    Ok(message)
}


pub fn deliver(rig: &mut Rig, now: u64, outgoing: &Outgoing) -> Result<Step, TestError> {
    let message = from_agent(&mut rig.agent, outgoing)?;
    Ok(on_nats(&mut rig.session, &rig.store, now, &plain(&message)))
}


pub fn opened(agent: &mut Channel, published: &[u8]) -> Result<Message, TestError> {
    let (kind, frame) = published.split_first().ok_or("empty publish")?;
    assert_eq!(*kind, KIND_FRAME);
    Ok(open(&mut agent.receive, frame)?)
}


pub fn only_publish(step: &Step) -> Result<&Vec<u8>, TestError> {
    assert_eq!(step.publish.len(), 1);
    Ok(step.publish.first().ok_or("nothing published")?)
}


pub fn closed_with(step: &Step) -> Result<CloseReason, TestError> {
    Ok(step.closed.ok_or("not closed")?.reason)
}


pub fn closed_of(step: &Step) -> Result<Closed, TestError> {
    Ok(step.closed.ok_or("not closed")?)
}


pub fn clock(rig: &mut Rig, now: u64) -> Step {
    on_clock(&mut rig.session, now)
}


pub fn is_quiet(step: &Step) -> bool {
    step.publish.is_empty() && step.items.is_empty() && step.closed.is_none() && step.refused == 0
}


pub fn single_item(step: &Step) -> Result<&AgentItem, TestError> {
    assert_eq!(step.items.len(), 1);
    Ok(step.items.first().ok_or("no item")?)
}
