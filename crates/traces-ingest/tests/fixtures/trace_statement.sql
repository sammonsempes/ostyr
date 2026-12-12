SELECT
    lower(hex(`trace_id`)) AS `trace`,
    lower(hex(`span_id`)) AS `span`,
    lower(hex(`parent_span_id`)) AS `parent`,
    leftUTF8(`service_name`, 64) AS `service`, toUInt32(length(`service_name`) - length(leftUTF8(`service_name`, 64))) AS `service_cut`,
    leftUTF8(`name`, 64) AS `span_name`, toUInt32(length(`name`) - length(leftUTF8(`name`, 64))) AS `span_name_cut`,
    leftUTF8(`kind`, 64) AS `kind_text`, toUInt32(length(`kind`) - length(leftUTF8(`kind`, 64))) AS `kind_cut`,
    leftUTF8(`status_code`, 64) AS `status`, toUInt32(length(`status_code`) - length(leftUTF8(`status_code`, 64))) AS `status_cut`,
    leftUTF8(`status_message`, 64) AS `message`, toUInt32(length(`status_message`) - length(leftUTF8(`status_message`, 64))) AS `message_cut`,
    toString(toUnixTimestamp64Nano(`start`)) AS `start_nanos`,
    toString(`duration_nanos`) AS `duration`,
    `event_count` AS `events`,
    `link_count` AS `links`,
    arrayMap(x -> leftUTF8(x, 64), arraySlice(mapKeys(`attributes`), 1, 16)) AS `attr_keys`, arrayMap(x -> toUInt32(length(x) - length(leftUTF8(x, 64))), arraySlice(mapKeys(`attributes`), 1, 16)) AS `attr_keys_cut`,
    arrayMap(x -> leftUTF8(x, 64), arraySlice(mapValues(`attributes`), 1, 16)) AS `attr_values`, arrayMap(x -> toUInt32(length(x) - length(leftUTF8(x, 64))), arraySlice(mapValues(`attributes`), 1, 16)) AS `attr_values_cut`,
    toUInt32(length(`attributes`)) AS `attr_total`
FROM `trace_spans`
WHERE `tenant` = {tenant:String}
    AND `trace_id` = toFixedString(unhex({trace:String}), 16)
    AND `start` >= toDateTime64({since:UInt64}, 0, 'UTC')
ORDER BY `start`, `span_id`
LIMIT 2001 SETTINGS max_result_bytes = 32752368, max_execution_time = 8, max_rows_to_read = 1000000, max_bytes_to_read = 1000000000, max_result_rows = 2001, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', read_overflow_mode = 'throw', read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', sort_overflow_mode = 'throw', set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', transfer_overflow_mode = 'throw', limit = 0, offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {}, date_time_output_format = 'simple' FORMAT JSONEachRow