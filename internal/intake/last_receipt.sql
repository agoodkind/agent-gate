select max(
    coalesce((select seq from sqlite_sequence where name = 'intake_receipts'), 0),
    coalesce((select max(receipt_id) from intake_receipts), 0)
);
