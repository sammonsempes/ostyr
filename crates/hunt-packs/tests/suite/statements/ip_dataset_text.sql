SELECT
toString(toUnixTimestamp64Milli(`@timestamp`)) AS out_time,
toValidUTF8(substring(`host.name`, 1, 128)) AS out_host,
toString(greatest(length(`host.name`), 128) - 128) AS out_host_omitted,
toValidUTF8(substring(`event.kind`, 1, 64)) AS out_kind,
toString(greatest(length(`event.kind`), 64) - 64) AS out_kind_omitted,
arrayMap(entry -> toValidUTF8(substring(entry, 1, 64)), arraySlice(`event.category`, 1, 8)) AS out_category,
toString(greatest(length(`event.category`), 8) - 8) AS out_category_omitted,
toString(arrayCount(entry -> length(entry) > 64, arraySlice(`event.category`, 1, 8))) AS out_category_cut,
toValidUTF8(substring(`event.action`, 1, 128)) AS out_action,
toString(greatest(length(`event.action`), 128) - 128) AS out_action_omitted,
toValidUTF8(substring(`event.outcome`, 1, 64)) AS out_outcome,
toString(greatest(length(`event.outcome`), 64) - 64) AS out_outcome_omitted,
toValidUTF8(substring(`event.dataset`, 1, 128)) AS out_dataset,
toString(greatest(length(`event.dataset`), 128) - 128) AS out_dataset_omitted,
toValidUTF8(substring(`user.name`, 1, 128)) AS out_user,
toString(greatest(length(`user.name`), 128) - 128) AS out_user_omitted,
toValidUTF8(substring(`source.ip`, 1, 64)) AS out_source_ip,
toString(greatest(length(`source.ip`), 64) - 64) AS out_source_ip_omitted,
toValidUTF8(substring(`destination.ip`, 1, 64)) AS out_destination_ip,
toString(greatest(length(`destination.ip`), 64) - 64) AS out_destination_ip_omitted,
toString(`destination.port`) AS out_destination_port,
toValidUTF8(substring(`process.name`, 1, 128)) AS out_process,
toString(greatest(length(`process.name`), 128) - 128) AS out_process_omitted,
toString(if(`event.ingested` > fromUnixTimestamp64Milli(0, 'UTC') AND `event.ingested` <= fromUnixTimestamp64Milli(9999999999999, 'UTC'), toUnixTimestamp64Milli(`event.ingested`), 0)) AS out_ingested,
toValidUTF8(substring(`message`, 1, 512)) AS out_message,
toString(greatest(length(`message`), 512) - 512) AS out_message_omitted
FROM events
PREWHERE `event.dataset` = {dataset:String}
WHERE tenant = {tenant:String}
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({upper_ms:Int64}, 'UTC')
AND has(`host.ip`, {ip:String})
AND `event.ingested` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `event.ingested` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')
AND positionCaseInsensitive(`message`, {text:String}) > 0
ORDER BY `event.ingested` DESC, `@timestamp` DESC, out_time, out_host, out_host_omitted, out_kind, out_kind_omitted, out_category, out_category_omitted, out_category_cut, out_action, out_action_omitted, out_outcome, out_outcome_omitted, out_dataset, out_dataset_omitted, out_user, out_user_omitted, out_source_ip, out_source_ip_omitted, out_destination_ip, out_destination_ip_omitted, out_destination_port, out_process, out_process_omitted, out_ingested, `event.sequence` NULLS FIRST, `_block_number`, `_part_offset`
LIMIT 51 OFFSET 0 SETTINGS max_execution_time = 10, max_rows_to_read = 10000000, max_bytes_to_read = 2000000000, query_plan_optimize_lazy_materialization = 1, query_plan_max_limit_for_lazy_materialization = 1051, max_result_rows = 51, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', read_overflow_mode = 'throw', read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', sort_overflow_mode = 'throw', set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', transfer_overflow_mode = 'throw', limit = 0, offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {}, date_time_output_format = 'simple' FORMAT JSONEachRow
