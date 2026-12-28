select group_concat(content, ',') from (select content from shared_values order by value_id);
