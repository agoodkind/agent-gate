select count(*) from sqlite_schema where type = 'index' and (name like '%time_idx' or name in ('decision_kind_idx', 'violation_rule_idx'));
