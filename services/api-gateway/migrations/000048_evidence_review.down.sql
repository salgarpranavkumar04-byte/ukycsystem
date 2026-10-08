BEGIN;
DROP INDEX reliance_link_basis_reuse;
DROP INDEX reliance_link_basis_holder_match;
DROP INDEX reliance_link_basis_liveness;
DROP INDEX reliance_link_basis_validity;
DROP INDEX reliance_link_basis_authenticity;
DROP TABLE review_tasks;
COMMIT;
