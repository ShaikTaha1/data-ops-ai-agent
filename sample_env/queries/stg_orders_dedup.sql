SELECT *
FROM raw_orders
WHERE status IN ('completed', 'refunded');
