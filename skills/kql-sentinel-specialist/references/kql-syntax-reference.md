# KQL Syntax Reference (complete)

> Reference file for the kql-sentinel-specialist skill. Author: Goodness Caleb Ibeh. Loaded on demand from KQL-SKILL.md.

## Core KQL Syntax

### Query Structure

Every KQL query flows left-to-right through a pipeline:

```kql
TableName
| where TimeGenerated > ago(24h)       // 1. Time filter FIRST
| where Column has "value"              // 2. Filter rows
| extend NewCol = expression            // 3. Compute new columns
| project Col1, Col2, NewCol            // 4. Select columns
| summarize count() by Col1             // 5. Aggregate
| order by count_ desc                  // 6. Sort
| take 100                              // 7. Limit
```

### Tabular Operators (Complete Reference)

| Operator | Purpose | Example |
|---|---|---|
| `where` | Filter rows | `where Status == "Failed"` |
| `extend` | Add computed column | `extend Duration = EndTime - StartTime` |
| `project` | Select/rename columns | `project UserName, IP = IPAddress` |
| `project-away` | Remove columns | `project-away TenantId, Type` |
| `project-rename` | Rename only | `project-rename User = AccountName` |
| `project-reorder` | Reorder columns | `project-reorder TimeGenerated, User, ...` |
| `project-keep` | Keep matching columns | `project-keep *Name*, TimeGenerated` |
| `summarize` | Aggregate | `summarize count() by bin(TimeGenerated, 1h)` |
| `distinct` | Unique values | `distinct UserPrincipalName` |
| `top` | Top N by column | `top 10 by count_ desc` |
| `take` / `limit` | Return N rows | `take 100` |
| `order by` / `sort by` | Sort | `order by TimeGenerated desc` |
| `join` | Combine tables | `join kind=inner (T2) on Key` |
| `union` | Stack tables | `union SecurityEvent, WindowsEvent` |
| `lookup` | Dimension lookup | `lookup kind=leftouter Users on UserId` |
| `mv-expand` | Expand arrays | `mv-expand AlertIds` |
| `mv-apply` | Apply per element | `mv-apply e = Entities on (where e.Type == "account")` |
| `parse` | Extract from string | `parse Message with * "user=" User " "` |
| `parse-where` | Parse + filter | `parse-where Message with "src=" IP:string` |
| `evaluate` | Plugin functions | `evaluate bag_unpack(DynamicCol)` |
| `render` | Visualize | `render timechart` |
| `as` | Name subquery | `T | where x > 0 | as hint.materialized=true T1` |
| `invoke` | Call function | `invoke MyFunction()` |
| `fork` | Parallel branches | `fork (summarize count()) (top 10 by x)` |
| `facet by` | Multi-dim breakdown | `facet by Status, User` |
| `sample` | Random sample | `sample 100` |
| `sample-distinct` | Distinct sample | `sample-distinct 10 of UserName` |
| `search` | Free-text search | `search "malware"` |
| `find` | Find across tables | `find where Account == "admin"` |
| `getschema` | Show schema | `SecurityEvent | getschema` |
| `count` | Count rows | `SecurityEvent | count` |
| `serialize` | Enable row_number | `serialize | extend rn = row_number()` |
| `range` | Generate series | `range x from 1 to 10 step 1` |
| `datatable` | Inline table | `datatable(Name:string, Value:int)["A",1]` |
| `externaldata` | External source | `externaldata(IP:string)[h@"https://..."] with (format="csv")` |
| `print` | Print expression | `print result = strcat("hello", " world")` |

### String Operators (Performance Hierarchy — Use the Fastest That Works)

**CRITICAL: Choose operators from top to bottom. Higher = faster.**

| Operator | Case Sensitive | Description | Performance |
|---|---|---|---|
| `==` | Yes | Exact match | ⚡ Fastest — indexed |
| `has` | No | Whole-term match | ⚡ Very fast — indexed |
| `has_cs` | Yes | Whole-term match (case-sensitive) | ⚡ Very fast — indexed |
| `has_any` | No | Any term in list | ⚡ Fast — indexed |
| `has_all` | No | All terms present | ⚡ Fast — indexed |
| `!has` | No | Negated has | ⚡ Fast |
| `in` | Yes | Exact match in list | ⚡ Fast — indexed |
| `in~` | No | Case-insensitive in | ⚡ Fast |
| `startswith` | No | Prefix match | 🟡 Medium |
| `startswith_cs` | Yes | Prefix match (CS) | 🟡 Medium |
| `endswith` | No | Suffix match | 🟡 Medium |
| `contains` | No | Substring anywhere | 🔴 Slow — full scan |
| `contains_cs` | Yes | Substring (CS) | 🔴 Slow |
| `matches regex` | Yes | Full regex | 🔴 Slowest — full scan |

**Rule: If `has` works, NEVER use `contains`. If `==` works, NEVER use `has`.**

### Numeric and Comparison Operators

```kql
| where Value == 42
| where Value != 0
| where Value > 100
| where Value >= 50 and Value <= 200
| where Value between (10 .. 100)
| where Value !between (0 .. 5)
| where isnotnull(Value)
| where isnotempty(StringCol)
| where isnan(FloatCol)  // NaN check
```

### Logical Operators

```kql
| where A and B
| where A or B
| where not(A)
| where A and (B or C)
```

### DateTime Functions (Complete)

```kql
// Time filtering
| where TimeGenerated > ago(1h)
| where TimeGenerated between (datetime(2024-01-01) .. datetime(2024-01-31))
| where TimeGenerated > startofday(now())
| where TimeGenerated > startofweek(now())
| where TimeGenerated > startofmonth(now())
| where TimeGenerated > startofyear(now())

// Time extraction
| extend Hour = datetime_part("Hour", TimeGenerated)
| extend DayOfWeek = dayofweek(TimeGenerated)        // timespan
| extend DayOfMonth = dayofmonth(TimeGenerated)
| extend DayOfYear = dayofyear(TimeGenerated)
| extend WeekOfYear = week_of_year(TimeGenerated)
| extend MonthOfYear = monthofyear(TimeGenerated)
| extend Year = getyear(TimeGenerated)

// Time binning
| summarize count() by bin(TimeGenerated, 1h)
| summarize count() by bin(TimeGenerated, 5m)
| summarize count() by bin_at(TimeGenerated, 1h, datetime(2024-01-01))

// Time arithmetic
| extend Tomorrow = TimeGenerated + 1d
| extend Duration = EndTime - StartTime
| extend DurationMinutes = datetime_diff("minute", EndTime, StartTime)

// Time formatting
| extend Formatted = format_datetime(TimeGenerated, "yyyy-MM-dd HH:mm:ss")
| extend UnixTime = unixtime_seconds_todatetime(EpochColumn)
| extend Epoch = datetime_to_unixtime(TimeGenerated)

// Time constants
ago(30d), ago(4h), ago(15m), ago(30s)
now(), now(-1d), now(1h)
datetime(2024-06-15T10:30:00Z)
```

### Aggregation Functions (Complete)

```kql
// Counting
count()                          // Row count
countif(Condition)               // Conditional count
dcount(Column)                   // Distinct count (HyperLogLog)
dcountif(Column, Condition)      // Conditional distinct count
count_distinct(Column)           // Exact distinct count (slower)

// Math
sum(Column), sumif(Col, Cond)
avg(Column), avgif(Col, Cond)
min(Column), minif(Col, Cond)
max(Column), maxif(Col, Cond)
stdev(Column), stdevif(Col, Cond)
variance(Column)
percentile(Column, 95)
percentiles(Column, 50, 90, 95, 99)
percentile_array(Column, dynamic([50, 90, 95, 99]))

// Collection
make_list(Column)                // Collect into array
make_list_if(Col, Cond)
make_set(Column)                 // Distinct values array
make_set_if(Col, Cond)
make_bag(DynamicCol)             // Merge property bags

// Statistical
arg_max(Column, *)               // Row with max value (return all columns)
arg_min(Column, *)               // Row with min value
any(Column)                      // Any value (non-deterministic)
take_any(Column)                 // Alias for any

// Time series
make_series count() default=0 on TimeGenerated from ago(7d) to now() step 1h
```

### Join Types

```kql
// Inner — only matching rows from both sides
T1 | join kind=inner (T2) on CommonKey

// Left outer — all rows from left, matching from right (nulls if no match)
T1 | join kind=leftouter (T2) on CommonKey

// Right outer — all rows from right, matching from left
T1 | join kind=rightouter (T2) on CommonKey

// Full outer — all rows from both sides
T1 | join kind=fullouter (T2) on CommonKey

// Left semi — rows from left that have a match in right (no right columns)
T1 | join kind=leftsemi (T2) on CommonKey

// Left anti — rows from left that have NO match in right
T1 | join kind=leftanti (T2) on CommonKey

// Right semi / Right anti — mirror of left variants
T1 | join kind=rightsemi (T2) on CommonKey
T1 | join kind=rightanti (T2) on CommonKey

// Inner unique — deduplicate right side first (DEFAULT if kind omitted)
T1 | join kind=innerunique (T2) on CommonKey

// Join on multiple keys
T1 | join (T2) on Key1, $left.LeftKey == $right.RightKey

// Join hints for performance
T1 | join hint.strategy=shuffle (T2) on Key      // Large-large join
T1 | join hint.strategy=broadcast (T2) on Key     // Small right table
T1 | join hint.num_partitions=4 (T2) on Key       // Partition hint
```

### Advanced Patterns

#### let Statements (Variables, Functions, Tabular)

```kql
// Scalar variable
let threshold = 5;
let lookback = 14d;
let targetUser = "admin@contoso.com";

// Dynamic list
let watchlist = dynamic(["10.0.0.1", "10.0.0.2", "192.168.1.100"]);

// Tabular expression
let FailedLogins = SigninLogs
    | where ResultType != "0"
    | where TimeGenerated > ago(1h);

// User-defined function
let GetSeverity = (count:long) {
    case(count > 100, "Critical",
         count > 50, "High",
         count > 10, "Medium",
         "Low")
};

// Function with tabular input
let EnrichWithGeo = (T:(IPAddress:string)) {
    T | extend GeoInfo = geo_info_from_ip_address(IPAddress)
};
```

#### materialize — Cache Intermediate Results

```kql
let cachedData = materialize(
    SecurityEvent
    | where TimeGenerated > ago(1h)
    | where EventID in (4624, 4625)
);
// Reuse without recomputation
cachedData | where EventID == 4624 | summarize Successes = count();
cachedData | where EventID == 4625 | summarize Failures = count();
```

#### mv-expand and mv-apply

```kql
// Expand dynamic array to rows
SecurityAlert
| mv-expand Entity = Entities
| extend EntityType = tostring(Entity.Type)

// Apply logic per array element
SecurityAlert
| mv-apply Entity = todynamic(Entities) on (
    where Entity.Type == "ip"
    | project IP = tostring(Entity.Address)
)
```

#### Dynamic / JSON Operations

```kql
// Parse JSON
| extend Parsed = parse_json(RawData)
| extend UserName = tostring(Parsed.user.name)
| extend Count = toint(Parsed.stats.count)

// Property bag
| extend Props = bag_pack("user", UserName, "ip", IPAddress)
| evaluate bag_unpack(CustomFields)

// Array operations
| where array_length(Entities) > 0
| extend FirstEntity = Entities[0]
| where set_has_element(IPList, IPAddress)
| extend Combined = array_concat(List1, List2)
| extend Sorted = array_sort_asc(Values)
```

#### parse Operator

```kql
// Simple parse
| parse Message with * "User " UserName " logged in from " IPAddress

// Parse with type hints
| parse Message with "Duration: " Duration:long "ms, Status: " Status:string

// Parse using regex
| parse kind=regex Message with @"src=(?P<SourceIP>\d+\.\d+\.\d+\.\d+)"

// Parse-where (only rows that match)
| parse-where Message with "Failed login for " User " from " IP
```

#### String Functions

```kql
strlen(s), tolower(s), toupper(s), trim(" ", s)
substring(s, start, length)
strcat(s1, s2, s3)                  // Concatenate
strcat_delim("-", s1, s2, s3)       // With delimiter
replace_string(s, old, new)
replace_regex(s, @"\d+", "NUM")     // Regex replace
split(s, delimiter)                  // Returns array
strcat_array(arr, delimiter)         // Array to string
extract(@"pattern(capture)", 1, s)  // Regex extract
extract_all(@"pattern", s)          // All matches
countof(s, "substring")             // Count occurrences
indexof(s, "sub")                   // First position (-1 if not found)
reverse(s)
hash_sha256(s), hash_md5(s)         // Hashing
base64_encode_tostring(s)
base64_decode_tostring(s)
url_encode(s), url_decode(s)
parse_url(s), parse_urlquery(s)
parse_path(s)
parse_json(s), parse_xml(s), parse_csv(s)
ipv4_is_private(ip)                 // Private range check
ipv4_is_in_range(ip, "10.0.0.0/8") // CIDR check
ipv4_compare(ip1, ip2)
format_ipv4(ip, prefix)             // Normalize IP
geo_info_from_ip_address(ip)        // GeoIP lookup
```

#### Conditional Functions

```kql
// iff — ternary
| extend Status = iff(ResultType == "0", "Success", "Failure")

// case — multi-branch
| extend Severity = case(
    Score > 90, "Critical",
    Score > 70, "High",
    Score > 40, "Medium",
    "Low"
  )

// coalesce — first non-null
| extend Name = coalesce(DisplayName, UserPrincipalName, AccountName, "Unknown")

// max_of / min_of — scalar max/min
| extend Latest = max_of(Time1, Time2, Time3)
```

#### Time Series and Anomaly Detection

```kql
// Create time series
SigninLogs
| make-series LoginCount=count() default=0
  on TimeGenerated from ago(30d) to now() step 1h

// Anomaly detection
| extend (anomalies, score, baseline) = series_decompose_anomalies(LoginCount, 1.5)

// Seasonal decomposition
| extend (baseline, seasonal, trend, residual) = series_decompose(LoginCount)

// Forecasting
| extend forecast = series_decompose_forecast(LoginCount, 24) // 24 points ahead

// Statistics on series
| extend (min, min_idx, max, max_idx, avg, stdev, variance) = series_stats(LoginCount)

// Sliding window
| extend MovingAvg = series_fir(LoginCount, repeat(1, 24), true, true) // 24-point moving avg

// Outlier detection
| extend outliers = series_outliers(LoginCount)
```

#### Row-Level Functions

```kql
// Row number
| serialize | extend RowNum = row_number()

// Previous/Next row
| serialize | extend PrevIP = prev(IPAddress), NextIP = next(IPAddress)

// Row cumulative sum
| serialize | extend RunningTotal = row_cumsum(Count)

// Session windows (group rows into sessions)
| serialize | extend SessionStart = row_window_session(TimeGenerated, 1h, 5m)  // session = max 1h from first row, max 5m gap between rows
```
