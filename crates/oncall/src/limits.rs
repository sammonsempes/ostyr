pub const MAX_FILE_BYTES: u64 = 262_144;


pub const MAX_NAME_LEN: u64 = 64;


pub const MAX_LAYERS: u64 = 8;


pub const MAX_PARTICIPANTS: u64 = 32;


pub const MAX_OVERRIDES: u64 = 256;


pub const MAX_HOLIDAYS: u64 = 366;


pub const MAX_PERIOD_DAYS: u64 = 366;


pub const MAX_LEVELS: u64 = 10;


pub const MAX_TARGETS: u64 = 16;


pub const SECONDS_PER_DAY: u64 = 86_400;


pub const MAX_DELAY_DAYS: u64 = 7;


pub const MAX_DELAY_SECONDS: u64 = MAX_DELAY_DAYS * SECONDS_PER_DAY;


pub const MAX_SILENCES: u64 = 1024;


pub const MAX_WINDOWS: u64 = 256;


pub const MAX_MATCHERS: u64 = 16;


pub const MAX_ASSETS: u64 = 256;


pub const MAX_VALUE_LEN: u64 = 256;


/// Longest asset id of a maintenance window, as cmdb's `MAX_ID_BYTES` (not imported, to keep the dependency graph).
pub const MAX_ASSET_BYTES: u64 = 512;


/// Assets shown per window in the maintenance list; the rest is counted in `assets_omitted`.
pub const MAX_LISTED_ASSETS: usize = 32;


pub const MAX_REGEX_LEN: u64 = 256;


pub const MAX_REGEX_BYTES: usize = 65_536;


pub const MAX_TEXT_LEN: u64 = 512;


pub const MAX_ALERTS: u64 = 10_000;


pub const MAX_GROUP_LABELS: u64 = 8;


pub const MAX_CHANNELS: u64 = 64;


pub const MAX_TARGET_LEN: u64 = 2048;


pub const MAX_PATH_LEN: u64 = 4096;


pub const MAX_REASON_LEN: usize = 256;


pub const SMTP_SUBJECT_LEN: usize = 200;


pub const SMTP_BODY_LEN: usize = 8_000;


pub const WEBHOOK_SUBJECT_LEN: usize = 200;


pub const WEBHOOK_BODY_LEN: usize = 4_000;


pub const NTFY_SUBJECT_LEN: usize = 100;


pub const NTFY_BODY_LEN: usize = 1_000;


pub const TEAMS_SUBJECT_LEN: usize = 150;


pub const TEAMS_BODY_LEN: usize = 4_000;


pub const SLACK_SUBJECT_LEN: usize = 150;


pub const SLACK_BODY_LEN: usize = 3_000;


pub const SMS_SUBJECT_LEN: usize = 40;


pub const SMS_BODY_LEN: usize = 160;


/// Discord subject cut; 2 x (150 + 1 + 800) = 1 902 UTF-16 units after escaping, under the 2 000 of `content`.
pub const DISCORD_SUBJECT_LEN: usize = 150;


pub const DISCORD_BODY_LEN: usize = 800;


/// Taken from the body before the cut when a link follows it: 1 902 - 2 x 100 + 195 for the longest link and its line break is 1 897 units.
pub const LINK_ROOM: usize = 100;


/// The `https` origin of the pages of Ostyr, in characters.
pub const MAX_PUBLIC_URL_CHARS: usize = 120;


/// The name of a machine or of an account in a message, in characters, without the marker of its cut.
pub const MAX_SHOWN_NAME_CHARS: usize = 64;


/// A line of a message that would keep fewer characters of its text is left out.
pub const MIN_CUT_CHARS: usize = 20;


/// Longest webhook id (digits) of a Discord secret.
pub const DISCORD_ID_LEN: usize = 32;


/// Longest webhook token of a Discord secret.
pub const DISCORD_TOKEN_LEN: usize = 128;


pub const MAX_SECRET_BYTES: u64 = 4096;


pub const MAX_TIMEOUT_MILLIS: u64 = 60_000;


pub const MAX_SECRET_DIRS: u64 = 1024;


pub const MAX_HOST_LEN: u64 = 253;


pub const MAX_USERNAME_LEN: u64 = MAX_VALUE_LEN;


pub const UTF8_MAX_BYTES: usize = 4;


pub const MAX_MAIL_SUBJECT_BYTES: usize = SMTP_SUBJECT_LEN * UTF8_MAX_BYTES;


pub const MAX_MAIL_BODY_BYTES: usize = SMTP_BODY_LEN * UTF8_MAX_BYTES;


pub const MAX_REPLY_LINE_BYTES: usize = 512;


pub const MAX_REPLY_BYTES: usize = 4096;


pub const READ_CHUNK_BYTES: usize = 512;


pub const WRITE_CHUNK_BYTES: usize = 1024;


pub const MAX_IO_STEPS: usize = 4096;


pub const MAX_CONNECT_ADDRESSES: usize = 8;


pub const MAX_ALERT_LEVEL: u32 = 10;


pub const MAX_FINGERPRINT_BYTES: usize = 256;


pub const MAX_OPEN_ALERTS: u32 = 1000;


pub const MAX_CHANNEL_NAME_BYTES: usize = 64;


pub const LINK_LIFETIME_SECONDS: i64 = 86_400;


pub const LINK_SKEW_SECONDS: i64 = 300;


pub const NONCE_BYTES: usize = 16;


pub const MAC_BYTES: usize = 32;


pub const MIN_LINK_KEY_BYTES: usize = 32;


pub const MAX_LINK_KEY_BYTES: u64 = 1024;


pub const MAX_TOKEN_CHARS: usize = 192;


pub const LINK_ACTION_ACKNOWLEDGE: u8 = 1;


pub const LINK_ACTION_RESOLVE: u8 = 2;


pub const MAX_SOURCE_TENANTS: u64 = 256;


pub const MAX_SOURCE_INTERVAL_SECONDS: u64 = 3600;


pub const SEVERITY_COUNT: usize = 5;


pub const MAX_SOURCE_TEXT_CHARS: usize = 256;


/// Outbox rows of unpolled tenants dropped per round.
pub const MAX_PURGE_PER_ROUND: usize = 1000;


/// Outbox rows older than a tenant's `added_at` consumed per poll.
pub const MAX_SKIP_PER_POLL: usize = 1000;


/// The poller lease lasts this many intervals.
pub const LEASE_FACTOR: u64 = 3;


/// Longest poller id, characters.
pub const MAX_HOLDER_CHARS: usize = 64;


/// Random bytes (hex-encoded in the id) that make each process's poller id its own.
pub const HOLDER_RANDOM_BYTES: usize = 8;


/// The server cancels a purge after this many milliseconds (`SET LOCAL statement_timeout`), before the client deadline gives up and before the shortest lease (`LEASE_FACTOR` seconds).
pub const PURGE_SERVER_TIMEOUT_MILLIS: u64 = 2_000;


/// A purge transaction idle for this many milliseconds (a holder stopped before COMMIT) is ended by the server, releasing the lease row lock; at most `PURGE_SERVER_TIMEOUT_MILLIS`.
pub const PURGE_IDLE_TIMEOUT_MILLIS: u64 = 2_000;


/// Client deadline of a purge, milliseconds: always above `PURGE_SERVER_TIMEOUT_MILLIS`, so the server cancels first and nothing commits after the client gave up.
pub const PURGE_CLIENT_DEADLINE_MILLIS: u64 = 5_000;


pub const MAX_SILENCE_DAYS: i64 = 30;


pub const SILENCE_SECONDS_PER_DAY: i64 = 86_400;


/// A silence lasts at most this long.
pub const MAX_SILENCE_SECONDS: i64 = MAX_SILENCE_DAYS * SILENCE_SECONDS_PER_DAY;


/// A silence file may start a silence at most this far ahead, so future silences cannot fill the cap.
pub const MAX_SILENCE_START_SECONDS: i64 = MAX_SILENCE_DAYS * SILENCE_SECONDS_PER_DAY;


pub const MAX_SILENCE_TENANTS: u64 = 256;


pub const DEFAULT_SILENCE_LIMIT: u32 = 50;


/// A silence holds an `equal` matcher with a non-empty value on one of these labels: narrower than a tenant, the labels the apply slice fills.
pub const SILENCE_ANCHOR_LABELS: [&str; 3] = ["rule", "asset", "check"];


/// No matcher of a silence names one of these labels: they span a tenant or a whole class of alerts.
pub const TENANT_WIDE_LABELS: [&str; 4] = ["tenant", "module", "source", "severity"];


/// Channel files one service lists for the dispatch.
pub const MAX_NOTIFY_CHANNELS: usize = 8;


/// Mapped severity names the dispatch sends.
pub const MAX_SEND_NAMES: u64 = 5;


/// Sends per round, at most.
pub const MAX_PER_ROUND_CAP: u64 = 100;


/// Failed attempts per alert and channel before it is given up, at most.
pub const MAX_ATTEMPTS_CAP: u64 = 10;


/// Seconds before an alert whose delivery is not known is sent again; doubled after each try.
pub const FIRST_WAIT_SECONDS: i64 = 60;


pub const WAIT_FACTOR: i64 = 2;


pub const MAX_WAIT_SECONDS: i64 = 900;


/// Alerts of one channel whose delivery is not known; at this number a new one that fails takes no place.
pub const MAX_HELD_ALERTS: usize = 32;


/// Seconds between two lines that say a channel stopped taking messages.
pub const AWAY_LINE_SECONDS: i64 = 600;


/// With a full list, seconds without a try of an alert that is not held after one that failed.
pub const NEWCOMER_PAUSE_SECONDS: i64 = 60;


/// With a full list, seconds at least between two starts at the oldest alert that is not held.
pub const SWEEP_SECONDS: i64 = 900;


/// Seconds between two lines that say the list of a channel is full.
pub const FULL_LINE_SECONDS: i64 = 3_600;


/// A cut at least this long is told in one line when the channel takes messages again.
pub const LATE_NOTICE_SECONDS: i64 = 300;


/// An alert opened less than this long before the return is not late.
pub const LATE_ALERT_SECONDS: i64 = 60;


/// Late alerts are counted up to one more than this.
pub const MAX_LATE_COUNT: usize = 1_000;


/// Seconds between two lines about a certificate that stays refused.
pub const CERTIFICATE_LINE_SECONDS: i64 = 3_600;


/// The resolve and the connect get the total deadline less this part of it, so the stage of a timeout is told.
pub const PHASE_RESERVE: u32 = 4;


/// Container lines read per run of the stack watch; every further line counts as refused.
pub const MAX_CONTAINERS: usize = 128;


/// Longest Compose service name, bytes.
pub const MAX_SERVICE_NAME: usize = 64;


/// Hex digits of a full container id.
pub const CONTAINER_ID_LEN: usize = 64;


/// A service that reads `unhealthy` this long is reported: two tries of a service that retries its store every 300 s.
pub const UNHEALTHY_AFTER_SECONDS: u64 = 600;


/// A service that does not serve for this long is reported: above the start period of 1 800 s and its failed checks.
pub const NOT_SERVING_AFTER_SECONDS: u64 = 2_100;


/// Steady service that forgets the past failures.
pub const SETTLED_AFTER_SECONDS: u64 = 1_800;


/// A problem that lasts is reported again after this long.
pub const REPEAT_AFTER_SECONDS: u64 = 86_400;


pub const SECONDS_PER_MINUTE: u64 = 60;


/// Output of one Docker command, bytes; more makes the state of the containers unread.
pub const MAX_DOCKER_BYTES: u64 = 65_536;


/// Seconds one Docker command gets before it is asked to end.
pub const DOCKER_LIMIT_SECONDS: u64 = 10;


/// Seconds after that before it is killed.
pub const DOCKER_KILL_AFTER_SECONDS: u64 = 2;


/// Settings file of the stack watch, bytes.
pub const MAX_WATCH_SETTINGS_BYTES: u64 = 16_384;


/// Names in `expected`, and in `ignored`.
pub const MAX_WATCH_NAMES: u64 = 128;


/// Bounds of the four times of the settings.
pub const MIN_WATCH_SECONDS: u64 = 60;


pub const MAX_WATCH_SECONDS: u64 = 604_800;


/// State file of the stack watch, bytes; the largest state that is written is below it.
pub const MAX_STATE_BYTES: u64 = 131_072;


/// Records of a state: 128 expected names, 128 containers, the five reserved names, 8 files and 4 disks.
pub const MAX_STATE_RECORDS: usize = 273;


/// End dates of the file and of the state.
pub const MAX_ENDS: usize = 64;


/// File of the end dates, bytes: 64 lines of the longest form are below it.
pub const MAX_ENDS_BYTES: u64 = 16_384;


/// Name of an end date, bytes.
pub const MAX_END_NAME: usize = 140;


/// The last second of the year 9999.
pub const MAX_END_SECONDS: u64 = 253_402_300_799;


/// Days before an end at which it is told, the smallest first; 0 is an end that has passed.
pub const END_STEPS_DAYS: [u64; 4] = [0, 1, 7, 30];


/// Free bytes under which the event bus may have stopped storing: ClickHouse stops at this figure, NATS at 0.
pub const DISK_FULL_BYTES: u64 = 2_147_483_648;


/// Free bytes from which the disk has room again for a restart of the bus.
pub const DISK_ROOM_BYTES: u64 = 3_221_225_472;


/// Seconds the room must last before the bus is restarted.
pub const ROOM_SECONDS: u64 = 180;


/// Seconds between two restarts of the bus.
pub const RESTART_WAIT_SECONDS: u64 = 600;


/// Seconds one restart or start of the bus gets: a frozen NATS takes 20.5.
pub const RESTART_LIMIT_SECONDS: u64 = 45;


/// Files whose age is judged.
pub const MAX_WATCH_FILES: u64 = 8;


/// Disks whose free space is judged.
pub const MAX_WATCH_DISKS: u64 = 4;


/// Bounds of the free space a disk must keep: 1 GiB and 16 TiB.
pub const MIN_FREE_BYTES: u64 = 1_073_741_824;


pub const MAX_FREE_BYTES: u64 = 17_592_186_044_416;


/// Path of a watched file or disk, bytes: 8 of the general `MAX_PATH_LEN` would pass the settings file and the state file.
pub const MAX_WATCH_FILE_PATH: u64 = 256;


/// Bounds of the age of a watched file: `MAX_WATCH_SECONDS` is too short for a weekly job with a margin.
pub const MIN_FILE_AGE_SECONDS: u64 = 3_600;


pub const MAX_FILE_AGE_SECONDS: u64 = 2_678_400;


/// A file time further ahead of the clock is not trusted: it would hide an old file until the clock reaches it.
pub const MAX_FILE_AHEAD_SECONDS: u64 = 300;


pub const MAX_UPTIME_BYTES: u64 = 64;


/// Deadline of the one send of a run.
pub const WATCH_SEND_TIMEOUT_MILLIS: u64 = 10_000;


/// Seconds to wait after the last try of a send, by the number of tries made; more tries wait `SEND_WAIT_MAX_SECONDS`.
pub const SEND_WAIT_SECONDS: [u64; 5] = [0, 0, 120, 240, 480];


pub const SEND_WAIT_MAX_SECONDS: u64 = 900;


/// Above this distance between the event and the alert, both times are shown.
pub const SEEN_APART_SECONDS: i64 = 300;


/// Messages of their own that one rule and level gets for one machine in an hour, when the settings name no number.
pub const DEFAULT_SAME_PER_HOUR: usize = 5;


pub const MAX_SAME_PER_HOUR_CAP: u64 = 1_000;


/// The hour of that bound.
pub const SAME_WINDOW_SECONDS: i64 = 3_600;


/// The oldest alert that waits is this old before the others are counted: a scan of ten minutes is told once.
pub const COUNT_AFTER_SECONDS: i64 = 600;


/// Alerts counted by one message; the others wait for the next one.
pub const MAX_COUNTED_ALERTS: usize = 10_000;


/// Groups of a channel whose count waits for its next try.
pub const MAX_COUNT_WAITS: usize = 32;
