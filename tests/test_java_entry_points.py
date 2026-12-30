from javaengine_util import write_tree, fresh_model
from checks.javaengine import entry_points


def _eps(tmp_path, files):
    write_tree(tmp_path, files)
    return entry_points.find(fresh_model(tmp_path))


def test_annotation_kinds_keep_todays_details(tmp_path):
    eps = _eps(tmp_path, {"src/main/java/com/x/J.java": '''package com.x;
class J {
  @Scheduled(cron = "0 0 * * * *") void nightly() {}
  @KafkaListener(topics = "orders") void onOrder(String m) {}
  @QueryMapping(name = "user") User user() { return null; }
  @SchemaMapping(field = "items") List<Item> items() { return null; }
  @ServiceActivator(inputChannel = "in") void act(Message<?> m) {}
  @ReadOperation Object read() { return null; }
  @EventListener void on(OrderPlaced e) {}
  void plain() {}
}'''})
    assert [(e.kind, e.detail, e.handler_name) for e in eps] == [
        ("Scheduled", "cron=0 0 * * * *", "nightly"), ("KafkaListener", "topics=orders", "onOrder"),
        ("QueryMapping", "name=user", "user"), ("SchemaMapping", "field=items", "items"),
        ("ServiceActivator", "inputChannel=in", "act"), ("ReadOperation", "", "read"),
        ("EventListener", "event=OrderPlaced", "on")]
    assert eps[0].source_start_line == 3 and eps[0].source_end_line == 3


def test_class_based_kinds(tmp_path):
    eps = _eps(tmp_path, {
        "src/main/resources/application.yml": "spring:\n  cloud:\n    function:\n      definition: process\n",
        "src/main/java/com/x/K.java": '''package com.x;
@WebFilter(urlPatterns = "/api/*") class AuthF extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) {} }
class I implements HandlerInterceptor { public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h) { return true; } }
class W implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry r) { r.addInterceptor(new I()).addPathPatterns("/admin/**"); } }
class Q implements Job { public void execute(JobExecutionContext c) {} }
class S extends TextWebSocketHandler { protected void handleTextMessage(WebSocketSession s, TextMessage m) {} }
class Fns { @Bean Function<String, String> process() { return x -> x; } @Bean CommandLineRunner init() { return a -> {}; } }
'''})
    got = {(e.kind, e.detail, e.handler_name) for e in eps}
    assert {("Filter", "urlPatterns=/api/*", "doFilterInternal"), ("HandlerInterceptor", "addPathPatterns=/admin/**", "preHandle"),
            ("QuartzJob", "", "execute"), ("WebSocketHandler", "", "handleTextMessage"),
            ("CloudStreamFunction", "binding=process", "process"), ("CommandLineRunner", "", "init")} <= got
    assert len(eps) == 6


def test_arrays_constants_and_unresolvable(tmp_path):
    eps = _eps(tmp_path, {"src/main/java/com/x/J.java": '''package com.x;
class J {
  static final String T = "a";
  @KafkaListener(topics = {T, "b"}) void one() {}
  @RabbitListener(queues = Other.Q) void two() {}
  @Scheduled(fixedRate = 5000) void three() {}
  @ManagedOperation void four() {}
  @EventListener void five(String a, String b) {}
}'''})
    assert [(e.kind, e.detail) for e in eps] == [
        ("KafkaListener", "topics=a,b"), ("RabbitListener", "queues=Other.Q"),
        ("Scheduled", "fixedRate=5000"), ("ManagedOperation", ""), ("EventListener", "")]


def test_library_supertypes_in_repo_chain_and_partial(tmp_path):
    eps = _eps(tmp_path, {"src/main/java/com/x/K.java": '''package com.x;
abstract class Base implements Filter { public void doFilter(ServletRequest a, ServletResponse b, FilterChain c) {} }
class Child extends Base { public void doFilter(ServletRequest a, ServletResponse b, FilterChain c) {} }
class R implements ApplicationRunner { public void run(ApplicationArguments a) {} }
class Broken implements Job { public void execute(JobExecutionContext c) { int x = ; } }
class NotRef { void doFilter() {} }
'''})
    got = sorted((e.kind, e.handler_name, e.file.rsplit("/", 1)[-1]) for e in eps)
    assert ("Filter", "doFilter", "K.java") in got
    assert sum(1 for e in eps if e.kind == "Filter") == 2
    assert ("ApplicationRunner", "run", "K.java") in got
    assert any(e.kind == "QuartzJob" for e in eps)
    assert not any(e.handler_name == "doFilter" and e.line == 6 for e in eps)


def test_cloud_stream_bindings_and_multiple_definitions(tmp_path):
    eps = _eps(tmp_path, {
        "src/main/resources/application.properties":
            "spring.cloud.function.definition=a;b|c\nspring.cloud.stream.bindings.sink-in-0.destination=t\n",
        "src/main/java/com/x/F.java": '''package com.x;
class F {
  @Bean Function<String, String> a() { return x -> x; }
  @Bean Consumer<String> c() { return x -> {}; }
  @Bean Consumer<String> sink() { return x -> {}; }
  @Bean Supplier<String> unused() { return () -> ""; }
  Function<String, String> notBean() { return null; }
}'''})
    assert sorted((e.kind, e.detail) for e in eps) == [
        ("CloudStreamFunction", "binding=a"), ("CloudStreamFunction", "binding=c"),
        ("CloudStreamFunction", "binding=sink")]


def test_interceptor_without_registration_and_sorting(tmp_path):
    eps = _eps(tmp_path, {
        "src/main/java/com/x/B.java": "package com.x;\nclass B implements AsyncHandlerInterceptor { public boolean preHandle(A a) { return true; } }\n",
        "src/main/java/com/x/A.java": "package com.x;\nclass A extends GenericFilterBean { public void doFilter(A a) {} }\n"})
    assert [(e.file.rsplit("/", 1)[-1], e.kind, e.detail) for e in eps] == [
        ("A.java", "Filter", ""), ("B.java", "HandlerInterceptor", "")]
