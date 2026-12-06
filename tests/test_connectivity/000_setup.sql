-- temporary table for the connectivity tests (dropped by the rollback)
create temporary table if not exists _test_connectivity
(
    id         serial primary key,
    value      text not null,
    created_at timestamp default now()
);

insert into _test_connectivity (value) values ('test_value');
