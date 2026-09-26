BEGIN;

DROP TABLE IF EXISTS institution_notices;
DROP TABLE IF EXISTS reliance_routes;
DROP TABLE IF EXISTS reliance_link_events;
DROP TABLE IF EXISTS reliance_link_basis;
DROP TABLE IF EXISTS reliance_links;
DROP FUNCTION IF EXISTS ukyc_reliance_basis_is_earned();

COMMIT;
