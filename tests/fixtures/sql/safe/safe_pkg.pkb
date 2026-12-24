CREATE OR REPLACE PACKAGE BODY safe_pkg AS
  PROCEDURE count_orders(p_customer IN VARCHAR2, p_out OUT NUMBER) IS
  BEGIN
    EXECUTE IMMEDIATE 'SELECT COUNT(*) FROM orders WHERE customer = :1' INTO p_out USING p_customer;
  EXCEPTION
    WHEN OTHERS THEN
      RAISE;
  END count_orders;
END safe_pkg;
/
