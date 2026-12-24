-- generic ORDS install script
BEGIN
  ORDS.DEFINE_MODULE(p_module_name => 'hr', p_base_path => '/hr/');
  ORDS.DEFINE_TEMPLATE(p_module_name => 'hr', p_pattern => 'employees/:id');
  ORDS.DEFINE_HANDLER(
    p_module_name => 'hr',
    p_pattern     => 'employees/:id',
    p_method      => 'GET',
    p_source_type => ORDS.source_type_query,
    p_source      => 'select * from employees where employee_id = :id');
  ORDS.DEFINE_HANDLER(
    p_module_name => 'hr',
    p_pattern     => 'search',
    p_method      => 'POST',
    p_source_type => ORDS.source_type_plsql,
    p_source      => q'[
BEGIN
  EXECUTE IMMEDIATE 'select name from staff where dept = ''' || :dept || '''';
END;
]');
  ORDS.DEFINE_PRIVILEGE(
    p_privilege_name => 'hr.access',
    p_roles          => owa.vc_arr('hr_role'),
    p_patterns       => owa.vc_arr('/hr/*'));
  ORDS.DEFINE_MODULE(p_module_name => 'sales', p_base_path => '/sales/');
  ORDS.DEFINE_HANDLER(
    p_module_name    => 'sales',
    p_pattern        => 'orders',
    p_method         => 'GET',
    p_source_type    => ORDS.source_type_collection_feed,
    p_items_per_page => 0,
    p_source         => 'select * from orders');
  ORDS.DEFINE_HANDLER(
    p_module_name => 'sales',
    p_pattern     => v_pattern,
    p_method      => 'GET',
    p_source_type => ORDS.source_type_query,
    p_source      => 'select 1 from dual');
  ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'APPDATA', p_auto_rest_auth => FALSE);
  ORDS.ENABLE_OBJECT(p_enabled => TRUE, p_schema => 'APPDATA', p_object => 'ITEMS', p_object_type => 'TABLE');
  COMMIT;
END;
/
