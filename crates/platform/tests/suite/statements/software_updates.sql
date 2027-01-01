SELECT DISTINCT
toValidUTF8(substring(`package.name`, 1, 129)) AS out_name,
toValidUTF8(substring(`package.architecture`, 1, 33)) AS out_architecture,
toValidUTF8(substring(`package.version`, 1, 129)) AS out_version,
toValidUTF8(substring(`ostyr.update.candidate_version`, 1, 129)) AS out_candidate,
toString(`ostyr.update.security` != 0) AS out_security
FROM events
PREWHERE tenant = {tenant:String}
AND `@timestamp` = fromUnixTimestamp64Milli({stamp_ms:Int64}, 'UTC')
AND `agent.id` = {agent:String}
AND `event.dataset` = 'ostyr.updates'
WHERE `ostyr.update.run_id` = {run_id:UInt64}
AND `ostyr.sent_at` = toDateTime64(0, 3, 'UTC')
ORDER BY out_name, out_architecture, out_version, out_candidate, out_security
LIMIT 1001 SETTINGS max_execution_time = 10, max_rows_to_read = 10000000, max_bytes_to_read = 2000000000, max_result_rows = 1001, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', read_overflow_mode = 'throw', read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', sort_overflow_mode = 'throw', set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', transfer_overflow_mode = 'throw', limit = 0, offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {}, date_time_output_format = 'simple' FORMAT JSONEachRow
