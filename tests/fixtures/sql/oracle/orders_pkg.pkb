CREATE OR REPLACE PACKAGE BODY orders_pkg AS
  PROCEDURE find_orders(p_customer IN VARCHAR2) IS
    v_cnt NUMBER;
  BEGIN
    EXECUTE IMMEDIATE 'SELECT COUNT(*) FROM orders WHERE customer = ''' || p_customer || '''' INTO v_cnt;
  EXCEPTION
    WHEN OTHERS THEN NULL;
  END find_orders;
END orders_pkg;
/
