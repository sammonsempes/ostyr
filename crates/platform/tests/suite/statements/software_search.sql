SELECT
a_dataset AS out_dataset,
toString(toUnixTimestamp64Milli(max(a_time))) AS out_newest_ms,
toString(argMax(a_kept, a_order)) AS out_newest_kept,
toValidUTF8(substring(argMax(a_outcome, a_order), 1, 65)) AS out_newest_outcome,
toString(argMax(a_complete, a_order)) AS out_newest_complete,
toString(countIf(a_complete = 1)) AS out_complete_runs,
toString(toUnixTimestamp64Milli(maxIf(a_time, a_complete = 1))) AS out_stamp_ms,
toString(argMaxIf(a_run, a_order, a_complete = 1)) AS out_run_id,
toString(argMaxIf(a_count, a_order, a_complete = 1)) AS out_count,
toString(argMaxIf(a_truncated, a_order, a_complete = 1)) AS out_truncated,
toString(argMaxIf(a_skipped, a_order, a_complete = 1)) AS out_skipped,
toString(argMaxIf(a_winget, a_order, a_complete = 1)) AS out_winget,
toString(argMaxIf(a_lists_age, a_order, a_complete = 1)) AS out_lists_age
FROM (
SELECT
`event.dataset` AS a_dataset,
`@timestamp` AS a_time,
multiIf(a_dataset = 'ostyr.packages.summary', `ostyr.package.run_id`, a_dataset = 'ostyr.software.summary', `ostyr.software.run_id`, `ostyr.update.run_id`) AS a_run,
multiIf(a_dataset = 'ostyr.packages.summary', `ostyr.package.outcome`, a_dataset = 'ostyr.software.summary', `ostyr.software.outcome`, `ostyr.update.outcome`) AS a_outcome,
multiIf(a_dataset = 'ostyr.packages.summary', `ostyr.package.count`, a_dataset = 'ostyr.software.summary', `ostyr.software.count`, `ostyr.update.count`) AS a_count,
multiIf(a_dataset = 'ostyr.packages.summary', `ostyr.package.truncated`, a_dataset = 'ostyr.software.summary', `ostyr.software.truncated`, `ostyr.update.truncated`) AS a_truncated,
multiIf(a_dataset = 'ostyr.packages.summary', `ostyr.package.skipped.line_too_long` + `ostyr.package.skipped.malformed` + `ostyr.package.skipped.bad_name` + `ostyr.package.skipped.unparsable_version` + `ostyr.package.skipped.no_source` + `ostyr.package.skipped.unknown_status` + `ostyr.package.skipped.event_too_long` + `ostyr.package.skipped.bad_source` + `ostyr.package.skipped.multi_line`, a_dataset = 'ostyr.software.summary', `ostyr.software.skipped.malformed` + `ostyr.software.skipped.control_chars` + `ostyr.software.skipped.line_too_long` + `ostyr.software.skipped.duplicate` + `ostyr.software.skipped.unknown_version` + `ostyr.software.skipped.event_too_long`, `ostyr.update.skipped.malformed` + `ostyr.update.skipped.control_characters` + `ostyr.update.skipped.line_too_long` + `ostyr.update.skipped.unparsable_version` + `ostyr.update.skipped.event_too_long` + `ostyr.update.skipped.duplicate` + `ostyr.update.skipped.unknown_version` + `ostyr.update.skipped.truncated`) AS a_skipped,
(a_dataset = 'ostyr.software.summary' OR `ostyr.update.origin` = 'winget') AS a_winget,
`ostyr.update.lists_age_seconds` AS a_lists_age,
`ostyr.sent_at` = toDateTime64(0, 3, 'UTC') AS a_kept,
(a_outcome = 'ok' AND a_kept = 1 AND (a_dataset = 'ostyr.updates.summary' OR a_count >= 1)) AS a_complete,
(a_time, a_run, a_count) AS a_order
FROM events
PREWHERE tenant = {tenant:String}
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
AND `agent.id` = {agent:String}
AND `event.dataset` IN ('ostyr.packages.summary', 'ostyr.software.summary', 'ostyr.updates.summary')
)
GROUP BY a_dataset
ORDER BY a_dataset SETTINGS max_execution_time = 10, max_rows_to_read = 10000000, max_bytes_to_read = 2000000000, max_result_rows = 3, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', read_overflow_mode = 'throw', read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', sort_overflow_mode = 'throw', set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', transfer_overflow_mode = 'throw', limit = 0, offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {}, date_time_output_format = 'simple' FORMAT JSONEachRow
