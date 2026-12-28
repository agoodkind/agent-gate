select exists(select 1 from sqlite_schema where type = 'index' and name = 'violation_rule_idx');
