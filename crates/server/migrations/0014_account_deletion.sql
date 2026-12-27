-- Deleting an account erases everything about it except its certificates: public keys and
-- the address, signed by the organization. Without them, nobody could verify what the person
-- wrote for others any more.
ALTER TABLE certificates DROP CONSTRAINT certificates_account_id_fkey;
