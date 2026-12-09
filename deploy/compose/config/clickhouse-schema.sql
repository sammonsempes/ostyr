CREATE TABLE IF NOT EXISTS `events`
(
    `@timestamp` DateTime64(3, 'UTC'),
    `tenant` LowCardinality(String),
    `tenant_tier` LowCardinality(String),
    `ecs.version` LowCardinality(String),
    `event.id` String,
    `event.kind` LowCardinality(String),
    `event.category` Array(LowCardinality(String)),
    `event.type` Array(LowCardinality(String)),
    `event.action` LowCardinality(String),
    `event.outcome` LowCardinality(String),
    `event.dataset` LowCardinality(String),
    `event.module` LowCardinality(String),
    `event.severity` UInt32,
    `event.sequence` UInt64,
    `message` String,
    `host.name` String,
    `host.id` String,
    `host.ip` Array(String),
    `host.os.type` LowCardinality(String),
    `user.name` String,
    `user.id` String,
    `user.domain` String,
    `source.ip` String,
    `source.port` UInt16,
    `source.domain` String,
    `destination.ip` String,
    `destination.port` UInt16,
    `destination.domain` String,
    `network.transport` LowCardinality(String),
    `network.direction` LowCardinality(String),
    `process.pid` UInt32,
    `process.name` String,
    `process.executable` String,
    `process.command_line` String,
    `process.args` Array(String),
    `process.working_directory` String,
    `process.parent.pid` UInt32,
    `process.parent.executable` String,
    `process.parent.command_line` String,
    `file.path` String,
    `file.size` UInt64,
    `event.code` LowCardinality(String),
    `event.provider` LowCardinality(String),
    `ostyr.exec_probe.limited` UInt64,
    `ostyr.exec_probe.kernel_dropped` UInt64,
    `ostyr.exec_probe.refused` UInt64,
    `ostyr.exec_probe.spool_full` UInt64,
    `ostyr.exec_probe.bad_time` UInt64,
    `ostyr.exec_probe.counter_unknown` UInt64,
    `ostyr.exec_probe.counter_went_down` UInt64,
    `agent.fim.type` LowCardinality(String),
    `agent.fim.path` String,
    `agent.fim.process` String,
    `agent.fim.name_match` UInt64,
    `agent.fim.mount_ambiguous` UInt64,
    `agent.fim.foreign_mount_ns` UInt64,
    `agent.fim.dentry_path` String,
    `agent.fim.existing` String,
    `agent.fim.created` String,
    `agent.fim.honeytoken` UInt64,
    `agent.fim.created_dentry` String,
    `agent.fim.source` String,
    `agent.fim.target` String,
    `agent.fim.source_dentry` String,
    `agent.fim.target_dentry` String,
    `agent.fim.policy` String,
    `agent.fim.function` String,
    `agent.fim.bytes` UInt64,
    `agent.capabilities.mode` LowCardinality(String),
    `agent.capabilities.missing` Array(LowCardinality(String)),
    `agent.capabilities.kernel` LowCardinality(String),
    `agent.capabilities.btf` UInt64,
    `agent.capabilities.kprobe_override` LowCardinality(String),
    `agent.capabilities.bpf_lsm_config` LowCardinality(String),
    `agent.capabilities.bpf_lsm_active` LowCardinality(String),
    `agent.capabilities.measured_at` UInt64,
    `agent.sensor.name` LowCardinality(String),
    `agent.sensor.state` LowCardinality(String),
    `agent.sensor.reason` String,
    `agent.sensor.previous` LowCardinality(String),
    `agent.sensor.since` UInt64,
    `agent.sensor.suppressed` UInt64,
    `package.name` String,
    `package.architecture` LowCardinality(String),
    `package.version` String,
    `ostyr.update.run_id` UInt64,
    `ostyr.update.candidate_version` String,
    `ostyr.update.security` UInt64,
    `ostyr.update.origin` String,
    `ostyr.update.advisory` String,
    `ostyr.update.severity` LowCardinality(String),
    `ostyr.update.count` UInt64,
    `ostyr.update.outcome` LowCardinality(String),
    `ostyr.update.exit_code` Int32,
    `ostyr.update.truncated` UInt64,
    `ostyr.update.counter_reset` UInt64,
    `ostyr.update.lists_age_seconds` UInt64,
    `ostyr.update.skipped.malformed` UInt64,
    `ostyr.update.skipped.control_characters` UInt64,
    `ostyr.update.skipped.line_too_long` UInt64,
    `ostyr.update.skipped.unparsable_version` UInt64,
    `ostyr.update.skipped.event_too_long` UInt64,
    `ostyr.package.run_id` UInt64,
    `ostyr.package.count` UInt64,
    `ostyr.package.source_name` String,
    `ostyr.package.source_version` String,
    `ostyr.package.outcome` LowCardinality(String),
    `ostyr.package.exit_code` Int32,
    `ostyr.package.truncated` UInt64,
    `ostyr.package.counter_reset` UInt64,
    `ostyr.package.skipped.line_too_long` UInt64,
    `ostyr.package.skipped.malformed` UInt64,
    `ostyr.package.skipped.bad_name` UInt64,
    `ostyr.package.skipped.unparsable_version` UInt64,
    `ostyr.package.skipped.no_source` UInt64,
    `ostyr.package.skipped.not_installed` UInt64,
    `ostyr.package.skipped.config_files` UInt64,
    `ostyr.package.skipped.unknown_status` UInt64,
    `ostyr.package.skipped.event_too_long` UInt64,
    `host.os.platform` LowCardinality(String),
    `host.os.version` LowCardinality(String),
    `agent.id` LowCardinality(String),
    `ostyr.package.skipped.bad_source` UInt64,
    `ostyr.package.skipped.multi_line` UInt64,
    `agent.command.kind` LowCardinality(String),
    `agent.command.key_class` LowCardinality(String),
    `agent.command.sequence` UInt64,
    `agent.command.issued_at` UInt64,
    `agent.command.reason` LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toDate(`@timestamp`)
ORDER BY (`tenant`, `@timestamp`)
TTL toDateTime(`@timestamp`) + toIntervalDay(90)
;
CREATE TABLE IF NOT EXISTS `metric_samples`
(
    `tenant` LowCardinality(String),
    `metric` LowCardinality(String),
    `unit` LowCardinality(String),
    `kind` Enum8('gauge' = 1, 'counter' = 2, 'histogram' = 3),
    `labels` Map(LowCardinality(String), String),
    `@timestamp` DateTime64(3, 'UTC'),
    `value` Float64
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(`@timestamp`)
ORDER BY (`tenant`, `metric`, `unit`, `kind`, `labels`, `@timestamp`)
TTL toDateTime(`@timestamp`) + toIntervalDay(7)
SETTINGS storage_policy = 'default'
;
CREATE TABLE IF NOT EXISTS `metric_rollup_1m`
(
    `tenant` LowCardinality(String),
    `metric` LowCardinality(String),
    `unit` LowCardinality(String),
    `kind` Enum8('gauge' = 1, 'counter' = 2, 'histogram' = 3),
    `labels` Map(LowCardinality(String), String),
    `bucket` DateTime64(3, 'UTC'),
    `value_min` SimpleAggregateFunction(min, Float64),
    `value_max` SimpleAggregateFunction(max, Float64),
    `value_sum` SimpleAggregateFunction(sum, Float64),
    `value_count` SimpleAggregateFunction(sum, UInt64),
    `value_last` SimpleAggregateFunction(anyLast, Float64)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(`bucket`)
ORDER BY (`tenant`, `metric`, `unit`, `kind`, `labels`, `bucket`)
TTL toDateTime(`bucket`) + toIntervalDay(30)
SETTINGS storage_policy = 'default'
;
CREATE TABLE IF NOT EXISTS `metric_rollup_1h`
(
    `tenant` LowCardinality(String),
    `metric` LowCardinality(String),
    `unit` LowCardinality(String),
    `kind` Enum8('gauge' = 1, 'counter' = 2, 'histogram' = 3),
    `labels` Map(LowCardinality(String), String),
    `bucket` DateTime64(3, 'UTC'),
    `value_min` SimpleAggregateFunction(min, Float64),
    `value_max` SimpleAggregateFunction(max, Float64),
    `value_sum` SimpleAggregateFunction(sum, Float64),
    `value_count` SimpleAggregateFunction(sum, UInt64),
    `value_last` SimpleAggregateFunction(anyLast, Float64)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(`bucket`)
ORDER BY (`tenant`, `metric`, `unit`, `kind`, `labels`, `bucket`)
TTL toDateTime(`bucket`) + toIntervalDay(180)
SETTINGS storage_policy = 'default'
;
CREATE TABLE IF NOT EXISTS `metric_rollup_1d`
(
    `tenant` LowCardinality(String),
    `metric` LowCardinality(String),
    `unit` LowCardinality(String),
    `kind` Enum8('gauge' = 1, 'counter' = 2, 'histogram' = 3),
    `labels` Map(LowCardinality(String), String),
    `bucket` DateTime64(3, 'UTC'),
    `value_min` SimpleAggregateFunction(min, Float64),
    `value_max` SimpleAggregateFunction(max, Float64),
    `value_sum` SimpleAggregateFunction(sum, Float64),
    `value_count` SimpleAggregateFunction(sum, UInt64),
    `value_last` SimpleAggregateFunction(anyLast, Float64)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(`bucket`)
ORDER BY (`tenant`, `metric`, `unit`, `kind`, `labels`, `bucket`)
TTL toDateTime(`bucket`) + toIntervalDay(1825)
SETTINGS storage_policy = 'default'
;
CREATE MATERIALIZED VIEW IF NOT EXISTS `metric_rollup_1m_mv` TO `metric_rollup_1m` DEFINER = schema SQL SECURITY DEFINER AS
SELECT `tenant`, `metric`, `unit`, `kind`, `labels`,
    toStartOfInterval(`@timestamp`, INTERVAL 1 MINUTE) AS `bucket`,
    min(`value`) AS `value_min`,
    max(`value`) AS `value_max`,
    sum(`value`) AS `value_sum`,
    count() AS `value_count`,
    anyLast(`value`) AS `value_last`
FROM `metric_samples`
GROUP BY `tenant`, `metric`, `unit`, `kind`, `labels`, `bucket`
;
CREATE MATERIALIZED VIEW IF NOT EXISTS `metric_rollup_1h_mv` TO `metric_rollup_1h` DEFINER = schema SQL SECURITY DEFINER AS
SELECT `tenant`, `metric`, `unit`, `kind`, `labels`,
    toStartOfInterval(`@timestamp`, INTERVAL 1 HOUR) AS `bucket`,
    min(`value`) AS `value_min`,
    max(`value`) AS `value_max`,
    sum(`value`) AS `value_sum`,
    count() AS `value_count`,
    anyLast(`value`) AS `value_last`
FROM `metric_samples`
GROUP BY `tenant`, `metric`, `unit`, `kind`, `labels`, `bucket`
;
CREATE MATERIALIZED VIEW IF NOT EXISTS `metric_rollup_1d_mv` TO `metric_rollup_1d` DEFINER = schema SQL SECURITY DEFINER AS
SELECT `tenant`, `metric`, `unit`, `kind`, `labels`,
    toStartOfInterval(`@timestamp`, INTERVAL 1 DAY) AS `bucket`,
    min(`value`) AS `value_min`,
    max(`value`) AS `value_max`,
    sum(`value`) AS `value_sum`,
    count() AS `value_count`,
    anyLast(`value`) AS `value_last`
FROM `metric_samples`
GROUP BY `tenant`, `metric`, `unit`, `kind`, `labels`, `bucket`
;
CREATE TABLE IF NOT EXISTS `trace_spans`
(
    `tenant` LowCardinality(String),
    `trace_id` FixedString(16),
    `span_id` FixedString(8),
    `parent_span_id` FixedString(8),
    `service_name` LowCardinality(String),
    `name` String,
    `kind` LowCardinality(String),
    `start` DateTime64(9, 'UTC'),
    `duration_nanos` UInt64,
    `status_code` LowCardinality(String),
    `status_message` String,
    `attributes` Map(String, String),
    `event_count` UInt32,
    `link_count` UInt32,
    INDEX `trace_id_bloom` `trace_id` TYPE bloom_filter(0.01) GRANULARITY 1
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(`start`)
ORDER BY (`tenant`, `service_name`, `start`)
TTL toDateTime(`start`) + toIntervalDay(7)
SETTINGS storage_policy = 'default'
;
