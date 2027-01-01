SELECT
toValidUTF8(substring(`agent.id`, 1, 65)) AS out_agent,
toString(toUnixTimestamp64Milli(max(`@timestamp`))) AS out_seen,
toValidUTF8(argMax(substring(`package.version`, 1, 33), (`@timestamp`, `event.ingested`, substring(`package.version`, 1, 33)))) AS out_version
FROM events
PREWHERE `event.dataset` = 'ostyr.agent.beat'
WHERE tenant = {tenant:String}
AND `package.name` = 'ostyr-agent'
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
GROUP BY `agent.id`
ORDER BY `agent.id`
LIMIT 1001 SETTINGS max_execution_time = 10, max_rows_to_read = 10000000, max_bytes_to_read = 2000000000, max_result_rows = 1001, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', read_overflow_mode = 'throw', read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', sort_overflow_mode = 'throw', set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', transfer_overflow_mode = 'throw', limit = 0, offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {}, date_time_output_format = 'simple' FORMAT JSONEachRow
