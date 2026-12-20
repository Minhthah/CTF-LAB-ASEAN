-- Systems Chronicle portal dump (SANITIZED SAMPLE - not production data)
CREATE TABLE users (id INT, username VARCHAR(64), role VARCHAR(32), pw_hash VARCHAR(128));
INSERT INTO users VALUES (1,'rbraden','admin','$2y$10$Qx9dEXAMPLEonlyNOThashREAL00000000000000000000000');
INSERT INTO users VALUES (2,'svcbackup','service','$2y$10$Zz0fEXAMPLEonlyNOThashREAL11111111111111111111111');
-- dump truncated for size; full archive in site-backup.zip
