CREATE OR REPLACE FUNCTION refresh_totals() RETURNS void AS $$
BEGIN
  UPDATE totals SET amount = amount + 1;
END;
$$ LANGUAGE plpgsql;
