ALTER TABLE vm_migration ADD COLUMN bytes_sent BIGINT UNSIGNED NULL AFTER bytes_copied;
