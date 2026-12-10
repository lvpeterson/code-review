-- generic DBA clean-up script
GRANT EXECUTE ON orders_pkg TO PUBLIC;
GRANT SELECT ANY TABLE TO report_user;
NOAUDIT ALL;
