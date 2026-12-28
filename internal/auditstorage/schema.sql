create table intake_events (
    seq integer primary key autoincrement,
    event_id text not null unique,
    schema_version integer not null,
    recorded_at text not null,
    system text not null,
    session_id text not null,
    turn_id text not null,
    event_name text not null,
    tool_name text not null,
    tool_use_id text not null,
    cwd text not null,
    effective_cwd text not null,
    command text not null,
    file_path text not null,
    raw_payload_hash text not null,
    hot_eval_latency_us integer,
    wire_input blob,
    normalized_input blob,
    provider_evidence blob,
    environment_evidence blob,
    recorded_detail_mask integer not null
);
create table intake_receipts (
    receipt_id integer primary key autoincrement,
    event_id text not null,
    received_at text not null,
    foreign key(event_id) references intake_events(event_id) on delete cascade,
    unique(receipt_id, event_id)
);
create table intake_deferred (
    receipt_id integer primary key,
    event_id text not null,
    state text not null,
    pending_at text,
    completed_at text,
    last_replay_at text,
    replay_count integer not null default 0,
    claim_owner text,
    claim_expires_at text,
    claim_attempt integer not null default 0,
    next_attempt_at text,
    foreign key(receipt_id, event_id)
    references intake_receipts(receipt_id, event_id) on delete cascade,
    check(state in ('none', 'pending', 'complete'))
);
create table gate_evaluations (
    evaluation_id text primary key,
    receipt_id integer not null,
    event_id text not null,
    attempt integer not null,
    mode text not null,
    config_hash text not null,
    engine_version text not null,
    engine_commit text not null,
    engine_build_hash text not null,
    input_hash text not null,
    started_at text not null,
    completed_at text not null,
    final_verdict text not null,
    final_source text not null,
    enforcement_action text not null,
    enforced integer not null,
    total_latency_us integer not null,
    layer_count integer not null default -1,
    label_count integer not null default -1,
    content_recorded integer not null,
    error_json blob,
    foreign key(receipt_id, event_id)
    references intake_receipts(receipt_id, event_id),
    foreign key(event_id) references intake_events(event_id)
);
-- Most evaluations have equal lists of rules. This table stores each different
-- value once. The views below return the values under the names of their columns.
create table shared_values (
    value_id integer primary key,
    content blob not null unique
);
create table gate_evaluation_layer_rows (
    evaluation_id text not null,
    layer_index integer not null,
    parent_layer_index integer,
    kind text not null,
    name text not null,
    status text not null,
    outcome text not null default '',
    verdict text not null default '',
    input_reference text not null,
    input_hash text not null,
    output_hash text not null,
    started_at text not null,
    completed_at text not null,
    latency_us integer not null,
    service_name text not null,
    service_version text not null,
    model_name text not null,
    model_version text not null,
    prompt_hash text not null,
    schema_hash text not null,
    cache_status text not null,
    cache_key_hash text not null,
    cache_entry_version integer,
    cache_expires_at text,
    error_code text not null,
    retry_count integer not null,
    rule_name text not null default '',
    checked_rules_id integer references shared_values(value_id),
    upstream_metadata_status text not null default '',
    request_id text not null default '',
    requested_model text not null default '',
    prompt_tokens integer not null default 0,
    cached_tokens integer not null default 0,
    completion_tokens integer not null default 0,
    input_json blob,
    output_id integer references shared_values(value_id),
    metadata_id integer references shared_values(value_id),
    error_message text,
    primary key(evaluation_id, layer_index),
    foreign key(evaluation_id) references gate_evaluations(evaluation_id)
    on delete cascade,
    foreign key(evaluation_id, parent_layer_index)
    references gate_evaluation_layer_rows(evaluation_id, layer_index)
);
create view gate_evaluation_layers as
select
    row.evaluation_id,
    row.layer_index,
    row.parent_layer_index,
    row.kind,
    row.name,
    row.status,
    row.outcome,
    row.verdict,
    row.input_reference,
    row.input_hash,
    row.output_hash,
    row.started_at,
    row.completed_at,
    row.latency_us,
    row.service_name,
    row.service_version,
    row.model_name,
    row.model_version,
    row.prompt_hash,
    row.schema_hash,
    row.cache_status,
    row.cache_key_hash,
    row.cache_entry_version,
    row.cache_expires_at,
    row.error_code,
    row.retry_count,
    row.rule_name,
    (select content from shared_values where value_id = row.checked_rules_id) as checked_rules_json,
    row.upstream_metadata_status,
    row.request_id,
    row.requested_model,
    row.prompt_tokens,
    row.cached_tokens,
    row.completion_tokens,
    row.input_json,
    (select content from shared_values where value_id = row.output_id) as output_json,
    (select content from shared_values where value_id = row.metadata_id) as metadata_json,
    row.error_message
from gate_evaluation_layer_rows as row;
create trigger gate_evaluation_layers_insert instead of insert on gate_evaluation_layers
begin
    insert into shared_values (content)
    select content from (
        select coalesce(new.checked_rules_json, '[]') as content
        union
        select new.output_json
        union
        select new.metadata_json
    ) as candidate
    where content is not null and not exists (
        select 1 from shared_values as saved
        where saved.content = candidate.content
    );
    insert into gate_evaluation_layer_rows values (
        new.evaluation_id,
        new.layer_index,
        new.parent_layer_index,
        new.kind,
        new.name,
        new.status,
        coalesce(new.outcome, ''),
        coalesce(new.verdict, ''),
        new.input_reference,
        new.input_hash,
        new.output_hash,
        new.started_at,
        new.completed_at,
        new.latency_us,
        new.service_name,
        new.service_version,
        new.model_name,
        new.model_version,
        new.prompt_hash,
        new.schema_hash,
        new.cache_status,
        new.cache_key_hash,
        new.cache_entry_version,
        new.cache_expires_at,
        new.error_code,
        new.retry_count,
        coalesce(new.rule_name, ''),
        (select value_id from shared_values
            where content = coalesce(new.checked_rules_json, '[]')),
        coalesce(new.upstream_metadata_status, ''),
        coalesce(new.request_id, ''),
        coalesce(new.requested_model, ''),
        coalesce(new.prompt_tokens, 0),
        coalesce(new.cached_tokens, 0),
        coalesce(new.completion_tokens, 0),
        new.input_json,
        (select value_id from shared_values
            where content = new.output_json),
        (select value_id from shared_values
            where content = new.metadata_json),
        new.error_message
    );
end;
create trigger gate_evaluation_layers_update instead of update on gate_evaluation_layers
begin
    insert into shared_values (content)
    select content from (
        select coalesce(new.checked_rules_json, '[]') as content
        union
        select new.output_json
        union
        select new.metadata_json
    ) as candidate
    where content is not null and not exists (
        select 1 from shared_values as saved
        where saved.content = candidate.content
    );
    update gate_evaluation_layer_rows set
        evaluation_id = new.evaluation_id,
        layer_index = new.layer_index,
        parent_layer_index = new.parent_layer_index,
        kind = new.kind,
        name = new.name,
        status = new.status,
        outcome = coalesce(new.outcome, ''),
        verdict = coalesce(new.verdict, ''),
        input_reference = new.input_reference,
        input_hash = new.input_hash,
        output_hash = new.output_hash,
        started_at = new.started_at,
        completed_at = new.completed_at,
        latency_us = new.latency_us,
        service_name = new.service_name,
        service_version = new.service_version,
        model_name = new.model_name,
        model_version = new.model_version,
        prompt_hash = new.prompt_hash,
        schema_hash = new.schema_hash,
        cache_status = new.cache_status,
        cache_key_hash = new.cache_key_hash,
        cache_entry_version = new.cache_entry_version,
        cache_expires_at = new.cache_expires_at,
        error_code = new.error_code,
        retry_count = new.retry_count,
        rule_name = coalesce(new.rule_name, ''),
        checked_rules_id = (select value_id from shared_values
            where content = coalesce(new.checked_rules_json, '[]')),
        upstream_metadata_status = coalesce(new.upstream_metadata_status, ''),
        request_id = coalesce(new.request_id, ''),
        requested_model = coalesce(new.requested_model, ''),
        prompt_tokens = coalesce(new.prompt_tokens, 0),
        cached_tokens = coalesce(new.cached_tokens, 0),
        completion_tokens = coalesce(new.completion_tokens, 0),
        input_json = new.input_json,
        output_id = (select value_id from shared_values
            where content = new.output_json),
        metadata_id = (select value_id from shared_values
            where content = new.metadata_json),
        error_message = new.error_message
    where evaluation_id = old.evaluation_id and layer_index = old.layer_index;
end;
create trigger gate_evaluation_layers_delete instead of delete on gate_evaluation_layers
begin
    delete from gate_evaluation_layer_rows where evaluation_id = old.evaluation_id and layer_index = old.layer_index;
end;
create table gate_evaluation_labels (
    evaluation_id text not null,
    namespace text not null,
    label_version integer not null,
    verdict text not null,
    source text not null,
    confidence real,
    created_at text not null,
    rationale text,
    primary key(evaluation_id, namespace, label_version),
    foreign key(evaluation_id) references gate_evaluations(evaluation_id)
    on delete cascade
);
create table events (
    event_id text primary key,
    schema_version integer,
    time text,
    level text,
    message text,
    system text,
    session_id text,
    turn_id text,
    event_name text,
    tool_use_id text,
    tool_name text,
    raw_payload_hash text
);
create table operations (
    event_id text primary key,
    cwd text,
    effective_cwd text,
    command text,
    file_path text,
    foreign key(event_id) references events(event_id) on delete cascade
);
create table decision_rows (
    event_id text primary key,
    kind text,
    can_block integer,
    rules_checked_id integer references shared_values(value_id),
    rules_matched_json text,
    foreign key(event_id) references events(event_id) on delete cascade
);
create view decisions as
select
    row.event_id,
    row.kind,
    row.can_block,
    (select content from shared_values where value_id = row.rules_checked_id) as rules_checked_json,
    row.rules_matched_json
from decision_rows as row;
create trigger decisions_insert instead of insert on decisions
begin
    insert into shared_values (content)
    select content from (
        select new.rules_checked_json as content
    ) as candidate
    where content is not null and not exists (
        select 1 from shared_values as saved
        where saved.content = candidate.content
    );
    insert into decision_rows values (
        new.event_id,
        new.kind,
        new.can_block,
        (select value_id from shared_values
            where content = new.rules_checked_json),
        new.rules_matched_json
    );
end;
create trigger decisions_update instead of update on decisions
begin
    insert into shared_values (content)
    select content from (
        select new.rules_checked_json as content
    ) as candidate
    where content is not null and not exists (
        select 1 from shared_values as saved
        where saved.content = candidate.content
    );
    update decision_rows set
        event_id = new.event_id,
        kind = new.kind,
        can_block = new.can_block,
        rules_checked_id = (select value_id from shared_values
            where content = new.rules_checked_json),
        rules_matched_json = new.rules_matched_json
    where event_id = old.event_id;
end;
create trigger decisions_delete instead of delete on decisions
begin
    delete from decision_rows where event_id = old.event_id;
end;
create table violations (
    id integer primary key autoincrement,
    event_id text,
    rule text,
    mode text,
    field_path text,
    file_path text,
    start integer,
    end integer,
    message text,
    foreign key(event_id) references events(event_id) on delete cascade
);
create index intake_time_idx on intake_events(recorded_at, seq);
create index intake_system_time_idx on intake_events(system, recorded_at, seq);
create index intake_session_time_idx on intake_events(session_id, recorded_at, seq);
create index intake_event_time_idx on intake_events(event_name, recorded_at, seq);
create index intake_tool_time_idx on intake_events(tool_name, recorded_at, seq);
create index receipt_event_idx on intake_receipts(event_id, receipt_id);
create index receipt_time_idx on intake_receipts(received_at, receipt_id);
create index deferred_due_idx on intake_deferred(state, next_attempt_at, receipt_id);
create index deferred_event_idx on intake_deferred(event_id, state);
create index evaluation_event_idx on gate_evaluations(event_id);
create unique index evaluation_attempt_idx on gate_evaluations(receipt_id, mode, attempt);
create index evaluation_time_idx on gate_evaluations(completed_at, evaluation_id);
create index evaluation_verdict_time_idx on gate_evaluations(final_verdict, completed_at, evaluation_id);
create index audit_time_idx on events(time, event_id);
create index audit_system_time_idx on events(system, time, event_id);
create index audit_session_time_idx on events(session_id, time, event_id);
create index audit_event_time_idx on events(event_name, time, event_id);
create index audit_tool_time_idx on events(tool_name, time, event_id);
create index decision_kind_idx on decision_rows(kind, event_id);
create index violation_rule_idx on violations(rule, event_id);
create index violation_event_idx on violations(event_id);
