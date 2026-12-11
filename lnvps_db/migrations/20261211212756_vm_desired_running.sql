ALTER TABLE vm ADD COLUMN desired_running TINYINT(1) NOT NULL DEFAULT 0;

UPDATE vm v
SET v.desired_running = COALESCE(
    (
        SELECT IF(h.action_type IN (2, 5), 0, 1)
        FROM vm_history h
        WHERE h.vm_id = v.id AND h.action_type IN (0, 1, 2, 3, 5)
        ORDER BY h.timestamp DESC, h.id DESC
        LIMIT 1
    ),
    IF(v.mac_address = 'ff:ff:ff:ff:ff:ff', 0, 1)
)
WHERE v.deleted = 0 AND v.disabled = 0;
