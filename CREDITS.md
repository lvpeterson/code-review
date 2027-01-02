# Credits for bundled data

The offline dependency checks use small data files that ship with this tool. This page says where each one comes from
and under which licence its source is published. The entries were selected and changed: only some records were taken,
and their fields were converted, shortened or reworded as described below. The publishers have not reviewed or endorsed
these files. Every entry carries the URL of the record or page it was taken from; the full, current record is there.

CC BY 4.0 is the [Creative Commons Attribution 4.0 International licence](https://creativecommons.org/licenses/by/4.0/).

## .NET: `checks/dnl/data/dnl_advisories.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `nuget`, `js` (advisories) | [GitHub Advisory Database](https://github.com/advisories) | CC BY 4.0 ([licence file](https://github.com/github/advisory-database/blob/main/LICENSE.md)) | A selection; ranges converted to this tool's notation; severity "critical" recorded as "high"; the summary is the advisory's title |
| `eol` (end-of-support dates) | [.NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core), Microsoft | not stated on that page | Dates only |

## Python: `checks/py/data/py_advisories.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `advisories` | [GitHub Advisory Database](https://github.com/advisories) | CC BY 4.0 ([licence file](https://github.com/github/advisory-database/blob/main/LICENSE.md)) | A selection; ranges converted to this tool's notation; summaries reworded |

## Python: `checks/py/data/py_eol.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `python` | [Python Developer's Guide](https://devguide.python.org/versions/) | CC0 1.0 ([licence file](https://github.com/python/devguide/blob/main/LICENSE)) | Dates only |
| `django` | [Django project](https://www.djangoproject.com/download/) | not stated on that page | Dates only |
| `flask`, `werkzeug` | [Pallets](https://palletsprojects.com/), page linked in each row | not checked | Release lines only |

## Go: `languages/go/data/go_advisories.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `modules` (advisories) | [Go vulnerability database](https://pkg.go.dev/vuln/) | CC BY 4.0 ([licence file](https://github.com/golang/vulndb/blob/master/LICENSE), for its data) | A selection; ranges converted to this tool's notation; summaries shortened or reworded |
| `go_releases` | [Go release history](https://go.dev/doc/devel/release) | CC BY 4.0 ([site terms](https://go.dev/copyright)) | Dates only |
| `unmaintained` | The projects' own pages, linked in each row | not checked | Short notes in our own words |

## Ruby: `languages/ruby/engine/data/rb_advisories.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `advisories` | [Ruby Advisory Database](https://github.com/rubysec/ruby-advisory-db), rubysec | no licence is named; its [licence file](https://github.com/rubysec/ruby-advisory-db/blob/master/LICENSE.txt) says contributions are released into the public domain, and that some information may come from the Open Source Vulnerability Database under that database's own terms | A selection; each summary is one line in our own words |
| `eol`: `rails` | [Ruby on Rails maintenance policy](https://rubyonrails.org/maintenance) | not stated on that page | Dates only |
| `eol`: `ruby` | [Ruby maintenance branches](https://www.ruby-lang.org/en/downloads/branches/) | not stated on that page | Dates only |

## Java: `checks/javaengine/data/java_advisories.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `advisories` | [GitHub Advisory Database](https://github.com/advisories), read from the Maven export of [OSV](https://osv.dev/) | CC BY 4.0 ([licence file](https://github.com/github/advisory-database/blob/main/LICENSE.md)) | A selection of packages and fields; ranges converted to this tool's notation; summaries shortened |

## Java: `checks/javaengine/data/java_boot_versions.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| versions | The `spring-boot-dependencies` files of [Spring Boot](https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/) | [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) | Versions of selected packages only, as a table |

## Java: `checks/javaengine/data/java_eol.json`

| Part | Source | Licence | What was changed |
|---|---|---|---|
| `products` (end-of-support dates) | [endoflife.date](https://endoflife.date/), page linked in each row | not checked | Dates only |

## Adding or refreshing data

These files are updated by hand, except the first two Java files: `tools/refresh_java_advisories.py` and
`tools/refresh_java_boot_versions.py` build them from files already on the computer and write source, licence and changes
at the top. In Java's dates each row names its page. Every other file starts with a `credit` entry holding the same
source, licence and change note. Keep it when rows are added, and add a source here and there when a row comes from a
new one. `tests/test_data_credits.py` fails when a credit is missing. For a new data file, add a section above in the
same layout and a line to `FILES` in that test.
