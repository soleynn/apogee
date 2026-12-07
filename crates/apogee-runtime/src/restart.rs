//! What the first moments of a game's life came to.

/// How a just-resolved game process settled.
///
/// The client can end the copy a launch started and bring up a fresh one on its own, within a second
/// or two of starting. Anything aimed at the first copy (a companion, a loader's payload, an access
/// grant) then misses the game the player ends up in, so whatever is about to target the game asks
/// this first.
///
/// # Examples
///
/// ```
/// use apogee_runtime::GameStart;
///
/// let start = GameStart::Restarted { from: 4100, to: 4180 };
/// assert_eq!(start.target(4100), 4180);
/// assert_eq!(GameStart::Steady.target(4100), 4100);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GameStart {
    /// The process the launch resolved is still the game.
    Steady,
    /// The process the launch resolved exited and a fresh copy came up in the same session, which is
    /// now the one tracked.
    Restarted {
        /// The process the launch resolved.
        from: i32,
        /// The copy that replaced it.
        to: i32,
    },
    /// The process the launch resolved exited and nothing replaced it in its session.
    Exited,
}

impl GameStart {
    /// The pid to aim at, given the one the launch resolved.
    #[must_use]
    pub const fn target(self, resolved: i32) -> i32 {
        match self {
            Self::Restarted { to, .. } => to,
            Self::Steady | Self::Exited => resolved,
        }
    }
}
