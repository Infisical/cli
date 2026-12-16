package mongodb

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func testFilter(config MongoDBProxyConfig) *responseFilter {
	return newResponseFilter(config, nil)
}

func rules(t *testing.T, mode string, list ...string) *masking.ColumnRules {
	t.Helper()
	c, err := masking.NewColumnRules(mode, list)
	require.NoError(t, err)
	return c
}

func marshal(t *testing.T, doc bson.D) bson.Raw {
	t.Helper()
	raw, err := bson.Marshal(doc)
	require.NoError(t, err)
	return raw
}

func cursorReply(t *testing.T, batchKey string, id int64, docs ...bson.D) bson.Raw {
	t.Helper()
	batch := bson.A{}
	for _, doc := range docs {
		batch = append(batch, doc)
	}
	return marshal(t, bson.D{
		{Key: "cursor", Value: bson.D{{Key: batchKey, Value: batch}, {Key: "id", Value: id}, {Key: "ns", Value: "crm.customers"}}},
		{Key: "ok", Value: 1.0},
	})
}

func customer(id int32) bson.D {
	return bson.D{
		{Key: "_id", Value: id},
		{Key: "name", Value: "Ana"},
		{Key: "ssn", Value: "123-45-6789"},
		{Key: "address", Value: bson.D{{Key: "street", Value: "1 Main St"}, {Key: "country", Value: "PT"}}},
		{Key: "contacts", Value: bson.A{
			bson.D{{Key: "email", Value: "ana@acme.com"}, {Key: "kind", Value: "work"}},
			bson.D{{Key: "email", Value: "ana@home.com"}, {Key: "kind", Value: "home"}},
		}},
	}
}

func batchOf(t *testing.T, reply bson.Raw) []bson.Raw {
	t.Helper()
	cursor := reply.Lookup("cursor").Document()
	batch, err := cursor.LookupErr("firstBatch")
	if err != nil {
		batch = cursor.Lookup("nextBatch")
	}
	values, err := batch.Array().Values()
	require.NoError(t, err)
	docs := make([]bson.Raw, 0, len(values))
	for _, value := range values {
		docs = append(docs, value.Document())
	}
	return docs
}

func isNull(t *testing.T, doc bson.Raw, path ...string) bool {
	t.Helper()
	value, err := doc.LookupErr(path...)
	require.NoError(t, err, "field %v should be present", path)
	return value.Type == bson.TypeNull
}

func str(doc bson.Raw, path ...string) string {
	return doc.Lookup(path...).StringValue()
}

func cursorID(t *testing.T, reply bson.Raw) int64 {
	t.Helper()
	id, ok := reply.Lookup("cursor", "id").Int64OK()
	require.True(t, ok)
	return id
}

func TestFilterMaskListedFields(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn", "crm.customers.address.street", "crm.customers.contacts.email"),
	})
	find := marshal(t, bson.D{{Key: "find", Value: "customers"}, {Key: "$db", Value: "crm"}})

	reply, kill, err := f.filterReply("find", "crm", find, cursorReply(t, "firstBatch", 0, customer(1)))

	require.NoError(t, err)
	require.Nil(t, kill)
	doc := batchOf(t, reply)[0]
	require.True(t, isNull(t, doc, "ssn"), "a masked field stays, as null")
	require.Equal(t, "Ana", str(doc, "name"))
	require.True(t, isNull(t, doc, "address", "street"))
	require.Equal(t, "PT", str(doc, "address", "country"))
	// Array elements share the array's path.
	for _, i := range []string{"0", "1"} {
		require.True(t, isNull(t, doc, "contacts", i, "email"))
		require.NotEmpty(t, str(doc, "contacts", i, "kind"))
	}
}

func TestFilterShowOnlyListedFields(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id", "crm.customers.address.country", "crm.customers.contacts.kind"),
	})

	reply, _, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, customer(1)))

	require.NoError(t, err)
	doc := batchOf(t, reply)[0]
	require.EqualValues(t, 1, doc.Lookup("_id").Int32())
	require.True(t, isNull(t, doc, "name"))
	require.True(t, isNull(t, doc, "ssn"))
	require.True(t, isNull(t, doc, "address", "street"))
	require.Equal(t, "PT", str(doc, "address", "country"))
	require.True(t, isNull(t, doc, "contacts", "0", "email"))
	require.Equal(t, "work", str(doc, "contacts", "0", "kind"))
}

func TestFilterLeavesMetadataCursorsToPatterns(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id"),
		MaxRows:     1,
	})
	reply := marshal(t, bson.D{
		{Key: "cursor", Value: bson.D{
			{Key: "firstBatch", Value: bson.A{bson.D{{Key: "name", Value: "customers"}}, bson.D{{Key: "name", Value: "orders"}}}},
			{Key: "id", Value: int64(0)},
			{Key: "ns", Value: "crm.$cmd.listCollections"},
		}},
		{Key: "ok", Value: 1.0},
	})

	filtered, _, err := f.filterReply("listCollections", "crm", nil, reply)

	require.NoError(t, err)
	batch := batchOf(t, filtered)
	require.Len(t, batch, 2)
	require.Equal(t, "customers", str(batch[0], "name"))
}

func TestFilterPatternsCoverStringsAndOtherValues(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{
			regexp.MustCompile(`\d{3}-\d{2}-\d{4}`),
			regexp.MustCompile(`^5550100$`),
			regexp.MustCompile(`secret_key`),
		}),
	})
	doc := bson.D{
		{Key: "ssn", Value: "SSN 123-45-6789"},
		{Key: "phone", Value: int64(5550100)},
		{Key: "count", Value: int32(7)},
		{Key: "secret_key", Value: "x"},
	}

	reply, _, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, doc))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	require.Equal(t, "SSN [MASKED]", str(out, "ssn"))
	require.True(t, isNull(t, out, "phone"))
	require.EqualValues(t, 7, out.Lookup("count").Int32())
	require.Equal(t, "x", str(out, "[MASKED]"), "a field named after a value is masked too")
}

func TestFilterMasksNumbersStoredAsDoubles(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{OutputMasker: masking.NewMatcherMasker([]masking.Matcher{masking.CardNumbers()})})
	doc := bson.D{{Key: "card", Value: 4111111111111111.0}, {Key: "balance", Value: 1234567.5}}

	reply, _, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, doc))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	require.True(t, isNull(t, out, "card"))
	require.Equal(t, 1234567.5, out.Lookup("balance").Double())
}

func TestFilterDistinct(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn")})
	reply := marshal(t, bson.D{{Key: "values", Value: bson.A{"123-45-6789", "987-65-4321"}}, {Key: "ok", Value: 1.0}})

	hidden, _, err := f.filterReply("distinct", "crm",
		marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "ssn"}}), reply)
	require.NoError(t, err)
	require.True(t, isNull(t, hidden, "values", "0"))
	require.True(t, isNull(t, hidden, "values", "1"))

	visible, _, err := f.filterReply("distinct", "crm",
		marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "name"}}), reply)
	require.NoError(t, err)
	require.Equal(t, "123-45-6789", str(visible, "values", "0"))
}

func TestFilterFindAndModifyValue(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn")})
	reply := marshal(t, bson.D{{Key: "value", Value: customer(1)}, {Key: "ok", Value: 1.0}})

	filtered, _, err := f.filterReply("findAndModify", "crm",
		marshal(t, bson.D{{Key: "findAndModify", Value: "customers"}}), reply)

	require.NoError(t, err)
	require.True(t, isNull(t, filtered, "value", "ssn"))
	require.Equal(t, "Ana", str(filtered, "value", "name"))
}

func TestFilterMasksErrorMessages(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)}),
	})
	reply := marshal(t, bson.D{
		{Key: "ok", Value: 1.0},
		{Key: "writeErrors", Value: bson.A{bson.D{
			{Key: "code", Value: int32(11000)},
			{Key: "errmsg", Value: `dup key: { ssn: "123-45-6789" }`},
			{Key: "keyValue", Value: bson.D{{Key: "ssn", Value: "123-45-6789"}}},
		}}},
	})

	filtered, _, err := f.filterReply("insert", "crm", nil, reply)

	require.NoError(t, err)
	require.Equal(t, `dup key: { ssn: "[MASKED]" }`, bson.Raw(filtered).Lookup("writeErrors", "0", "errmsg").StringValue())
	require.Equal(t, "[MASKED]", bson.Raw(filtered).Lookup("writeErrors", "0", "keyValue", "ssn").StringValue())
}

func TestFilterCapsRowsAcrossBatches(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 3})
	find := marshal(t, bson.D{{Key: "find", Value: "customers"}, {Key: "lsid", Value: bson.D{{Key: "id", Value: "s"}}}})

	first, kill, err := f.filterReply("find", "crm", find, cursorReply(t, "firstBatch", 42, customer(1), customer(2)))
	require.NoError(t, err)
	require.Nil(t, kill)
	require.Len(t, batchOf(t, first), 2)
	require.EqualValues(t, 42, cursorID(t, first))

	getMore := marshal(t, bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}})
	next, kill, err := f.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 42, customer(3), customer(4)))
	require.NoError(t, err)
	require.Len(t, batchOf(t, next), 1)
	require.EqualValues(t, 42, cursorID(t, next), "the client can still ask for more and learn why there's none")
	require.Equal(t, &cursorKill{database: "crm", collection: "customers", id: 42}, kill)
	require.Empty(t, f.returned.seen)

	command, err := killCursorsCommand(kill, find)
	require.NoError(t, err)
	require.Equal(t, "customers", bson.Raw(command).Lookup("killCursors").StringValue())
	require.Equal(t, "s", bson.Raw(command).Lookup("lsid", "id").StringValue())

	// The server no longer has the cursor, but the client is told why.
	gone := marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(cursorNotFoundCode)}, {Key: "errmsg", Value: "cursor id 42 not found"}})
	reply, kill, err := f.filterReply("getMore", "crm", getMore, gone)
	require.NoError(t, err)
	require.Nil(t, kill)
	require.Equal(t, "Infisical stopped this query at 3 documents (Max Rows Returned). Add a limit of 3 to read the results without this error.", str(reply, "errmsg"))
	require.Empty(t, f.returned.capped)
}

func TestFilterReportsDocumentsHeldBackFromAFinishedCursor(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 1})

	reply, kill, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, customer(1), customer(2)))
	require.NoError(t, err)
	require.Nil(t, kill)
	require.Len(t, batchOf(t, reply), 1)
	id := cursorID(t, reply)
	require.NotZero(t, id, "the client is left a cursor to ask for more on")

	getMore := marshal(t, bson.D{{Key: "getMore", Value: id}, {Key: "collection", Value: "customers"}})
	gone := marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(cursorNotFoundCode)}})
	reply, _, err = f.filterReply("getMore", "crm", getMore, gone)
	require.NoError(t, err)
	require.Equal(t, "Infisical stopped this query at 1 document (Max Rows Returned). Add a limit of 1 to read the results without this error.", str(reply, "errmsg"))
}

func TestFilterChecksForMoreAfterABatchEndsAtTheCap(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 2})
	getMore := marshal(t, bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}})

	reply, kill, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 42, customer(1), customer(2)))
	require.NoError(t, err)
	require.Nil(t, kill, "the server's next batch says whether anything is held back")
	require.EqualValues(t, 42, cursorID(t, reply))

	reply, kill, err = f.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 42, customer(3)))
	require.NoError(t, err)
	require.Equal(t, &cursorKill{database: "crm", collection: "customers", id: 42}, kill)
	require.Equal(t, "Infisical stopped this query at 2 documents (Max Rows Returned). Add a limit of 2 to read the results without this error.", str(reply, "errmsg"))

	// A cursor that had nothing left ends as usual.
	_, _, err = f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 42, customer(1), customer(2)))
	require.NoError(t, err)
	reply, kill, err = f.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 0))
	require.NoError(t, err)
	require.Nil(t, kill)
	require.Empty(t, batchOf(t, reply))
	require.Zero(t, cursorID(t, reply))
	require.Empty(t, f.returned.capped)
}

func TestFilterForgetsCappedCursorsTheClientCloses(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 1})
	_, _, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 42, customer(1), customer(2)))
	require.NoError(t, err)
	require.Len(t, f.returned.capped, 1)

	kill := marshal(t, bson.D{{Key: "killCursors", Value: "customers"}, {Key: "cursors", Value: bson.A{int64(42)}}})
	_, _, err = f.filterReply("killCursors", "crm", kill, marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "cursorsNotFound", Value: bson.A{int64(42)}}}))
	require.NoError(t, err)
	require.Empty(t, f.returned.capped)
}

func TestFilterCapsAFinalGetMoreBatch(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 3})

	_, _, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 42, customer(1), customer(2)))
	require.NoError(t, err)

	getMore := marshal(t, bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}})
	final, kill, err := f.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 0, customer(3), customer(4)))
	require.NoError(t, err)
	require.Nil(t, kill)
	require.Len(t, batchOf(t, final), 1)
	require.Empty(t, f.returned.seen)
}

func TestFilterCapsAFinishedFirstBatch(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 1})

	reply, kill, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, customer(1), customer(2)))

	require.NoError(t, err)
	require.Nil(t, kill, "a cursor the server already closed needs no kill")
	require.Len(t, batchOf(t, reply), 1)
}

func TestFilterCountsACursorAcrossConnections(t *testing.T) {
	counts := newCursorCounts()
	config := MongoDBProxyConfig{MaxRows: 3}
	first, second := newResponseFilter(config, counts), newResponseFilter(config, counts)

	_, _, err := first.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 42, customer(1), customer(2)))
	require.NoError(t, err)

	getMore := marshal(t, bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}})
	next, kill, err := second.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 42, customer(3), customer(4)))
	require.NoError(t, err)
	require.NotNil(t, kill)
	require.Len(t, batchOf(t, next), 1)
}

func TestNoFilterWithoutPolicies(t *testing.T) {
	require.Nil(t, testFilter(MongoDBProxyConfig{}))
}

func TestFilterCapsCollectionlessAggregates(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 1})
	agg := marshal(t, bson.D{{Key: "aggregate", Value: int32(1)}})
	reply := marshal(t, bson.D{
		{Key: "ok", Value: 1.0},
		{Key: "cursor", Value: bson.D{
			{Key: "id", Value: int64(0)},
			{Key: "ns", Value: "crm.$cmd.aggregate"},
			{Key: "firstBatch", Value: bson.A{customer(1), customer(2)}},
		}},
	})

	filtered, _, err := f.filterReply("aggregate", "crm", agg, reply)

	require.NoError(t, err)
	require.Len(t, batchOf(t, filtered), 1)
}

func TestFilterCapsDistinctValues(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 2})
	distinct := marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "name"}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "values", Value: bson.A{"a", "b", "c"}}})

	filtered, _, err := f.filterReply("distinct", "crm", distinct, reply)

	require.NoError(t, err)
	values, err := bson.Raw(filtered).Lookup("values").Array().Values()
	require.NoError(t, err)
	require.Len(t, values, 2)
}

func TestFilterForgetsKilledCursors(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 5})
	find := marshal(t, bson.D{{Key: "find", Value: "customers"}})
	_, _, err := f.filterReply("find", "crm", find, cursorReply(t, "firstBatch", 42, customer(1)))
	require.NoError(t, err)
	require.Len(t, f.returned.seen, 1)

	kill := marshal(t, bson.D{{Key: "killCursors", Value: "customers"}, {Key: "cursors", Value: bson.A{int64(42)}}})

	// A rejected killCursors closed nothing, so the count stays.
	_, _, err = f.filterReply("killCursors", "crm", kill, marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(14)}}))
	require.NoError(t, err)
	require.Len(t, f.returned.seen, 1)

	// So does a getMore that fails for any reason other than the cursor being gone.
	getMore := marshal(t, bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}})
	_, _, err = f.filterReply("getMore", "crm", getMore, marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(2)}}))
	require.NoError(t, err)
	require.Len(t, f.returned.seen, 1)

	_, _, err = f.filterReply("killCursors", "crm", kill, marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "cursorsKilled", Value: bson.A{int64(42)}}}))
	require.NoError(t, err)
	require.Empty(t, f.returned.seen)
}

func TestFilterMasksDistinctThroughArrayIndexes(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.contacts.email")})
	distinct := marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "contacts.0.email"}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "values", Value: bson.A{"ana@acme.com"}}})

	filtered, _, err := f.filterReply("distinct", "crm", distinct, reply)

	require.NoError(t, err)
	values, err := bson.Raw(filtered).Lookup("values").Array().Values()
	require.NoError(t, err)
	require.Equal(t, bson.TypeNull, values[0].Type)
}

func TestFilterMasksCurrentOpByPattern(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)}),
	})
	reply := marshal(t, bson.D{
		{Key: "ok", Value: 1.0},
		{Key: "inprog", Value: bson.A{bson.D{{Key: "command", Value: bson.D{{Key: "filter", Value: bson.D{{Key: "ssn", Value: "123-45-6789"}}}}}}}},
	})

	filtered, _, err := f.filterReply("currentOp", "admin", nil, reply)

	require.NoError(t, err)
	require.Equal(t, "[MASKED]", bson.Raw(filtered).Lookup("inprog", "0", "command", "filter", "ssn").StringValue())
}

func TestFilterMasksDistinctThroughNumericKeys(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.profile.2024.ssn")})
	distinct := marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "profile.2024.ssn"}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "values", Value: bson.A{"123-45-6789"}}})

	filtered, _, err := f.filterReply("distinct", "crm", distinct, reply)

	require.NoError(t, err)
	values, err := bson.Raw(filtered).Lookup("values").Array().Values()
	require.NoError(t, err)
	require.Equal(t, bson.TypeNull, values[0].Type)
}

func TestFilterMasksOtherReplyFieldsByPattern(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)}),
	})
	reply := marshal(t, bson.D{
		{Key: "totalLinesWritten", Value: int32(1)},
		{Key: "log", Value: bson.A{`{"msg":"Slow query","attr":{"command":{"filter":{"ssn":"123-45-6789"}}}}`}},
		{Key: "queryPlanner", Value: bson.D{{Key: "parsedQuery", Value: bson.D{{Key: "ssn", Value: bson.D{{Key: "$eq", Value: "123-45-6789"}}}}}}},
		{Key: "errorLabels", Value: bson.A{"123-45-6789"}},
		{Key: "ok", Value: 1.0},
	})

	filtered, _, err := f.filterReply("getLog", "admin", nil, reply)

	require.NoError(t, err)
	out := bson.Raw(filtered)
	require.Equal(t, `{"msg":"Slow query","attr":{"command":{"filter":{"ssn":"[MASKED]"}}}}`, str(out, "log", "0"))
	require.Equal(t, "[MASKED]", str(out, "queryPlanner", "parsedQuery", "ssn", "$eq"))
	require.EqualValues(t, 1, out.Lookup("totalLinesWritten").Int32())
	require.Equal(t, "123-45-6789", str(out, "errorLabels", "0"), "drivers act on protocol fields")
}

const resumeToken = "8264F1A2B3000000012B022C0100296E5A10046C1B5A"

func changeEvent(coll string, fields ...bson.E) bson.D {
	return append(bson.D{
		{Key: "_id", Value: bson.D{{Key: "_data", Value: resumeToken}}},
		{Key: "operationType", Value: "insert"},
		{Key: "ns", Value: bson.D{{Key: "db", Value: "crm"}, {Key: "coll", Value: coll}}},
	}, fields...)
}

func changeStreamReply(t *testing.T, ns string, events ...bson.D) bson.Raw {
	t.Helper()
	batch := bson.A{}
	for _, event := range events {
		batch = append(batch, event)
	}
	return marshal(t, bson.D{
		{Key: "cursor", Value: bson.D{
			{Key: "firstBatch", Value: batch},
			{Key: "postBatchResumeToken", Value: bson.D{{Key: "_data", Value: resumeToken}}},
			{Key: "id", Value: int64(42)},
			{Key: "ns", Value: ns},
		}},
		{Key: "ok", Value: 1.0},
	})
}

func TestFilterMasksChangeEventDocuments(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules:  rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn"),
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`8264F1[0-9A-F]+`)}),
	})
	event := changeEvent("customers",
		bson.E{Key: "documentKey", Value: bson.D{{Key: "_id", Value: int32(1)}}},
		bson.E{Key: "fullDocument", Value: customer(1)},
	)

	reply, kill, err := f.filterReply("aggregate", "crm", nil, changeStreamReply(t, "crm.customers", event))

	require.NoError(t, err)
	require.Nil(t, kill)
	out := batchOf(t, reply)[0]
	require.True(t, isNull(t, out, "fullDocument", "ssn"))
	require.Equal(t, "Ana", str(out, "fullDocument", "name"))
	require.Equal(t, resumeToken, str(out, "_id", "_data"), "the driver resumes from this token")
	require.Equal(t, "insert", str(out, "operationType"))
}

func TestFilterShowOnlyKeepsChangeEventEnvelope(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id", "crm.customers.name"),
	})
	event := changeEvent("customers",
		bson.E{Key: "documentKey", Value: bson.D{{Key: "_id", Value: int32(1)}}},
		bson.E{Key: "fullDocument", Value: customer(1)},
	)

	reply, _, err := f.filterReply("aggregate", "crm", nil, changeStreamReply(t, "crm.customers", event))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	require.Equal(t, resumeToken, str(out, "_id", "_data"))
	require.Equal(t, "customers", str(out, "ns", "coll"))
	require.EqualValues(t, 1, out.Lookup("documentKey", "_id").Int32())
	require.Equal(t, "Ana", str(out, "fullDocument", "name"))
	require.True(t, isNull(t, out, "fullDocument", "ssn"))
}

func TestFilterUsesEachChangeEventsCollection(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn")})
	customers := changeEvent("customers", bson.E{Key: "fullDocument", Value: bson.D{{Key: "ssn", Value: "123-45-6789"}}})
	orders := changeEvent("orders", bson.E{Key: "fullDocument", Value: bson.D{{Key: "ssn", Value: "not a secret"}}})

	reply, _, err := f.filterReply("aggregate", "crm", nil, changeStreamReply(t, "crm.$cmd.aggregate", customers, orders))

	require.NoError(t, err)
	events := batchOf(t, reply)
	require.True(t, isNull(t, events[0], "fullDocument", "ssn"))
	require.Equal(t, "not a secret", str(events[1], "fullDocument", "ssn"))
}

func TestFilterMasksUpdatedFields(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn", "crm.customers.contacts.email")})
	event := changeEvent("customers", bson.E{Key: "updateDescription", Value: bson.D{
		{Key: "updatedFields", Value: bson.D{
			{Key: "ssn", Value: "123-45-6789"},
			{Key: "name", Value: "Ana"},
			{Key: "contacts.1.email", Value: "ana@home.com"},
			{Key: "contacts.0", Value: bson.D{{Key: "email", Value: "ana@acme.com"}, {Key: "kind", Value: "work"}}},
		}},
		{Key: "removedFields", Value: bson.A{"nickname"}},
	}})

	reply, _, err := f.filterReply("getMore", "crm", nil, changeStreamReply(t, "crm.customers", event))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	fields := out.Lookup("updateDescription", "updatedFields").Document()
	require.Equal(t, bson.TypeNull, fields.Lookup("ssn").Type)
	require.Equal(t, "Ana", fields.Lookup("name").StringValue())
	require.Equal(t, bson.TypeNull, fields.Lookup("contacts.1.email").Type)
	require.Equal(t, bson.TypeNull, fields.Lookup("contacts.0", "email").Type)
	require.Equal(t, "work", fields.Lookup("contacts.0", "kind").StringValue())
	require.Equal(t, "nickname", str(out, "updateDescription", "removedFields", "0"))
}

func TestFilterDoesNotCapChangeStreams(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 1})

	reply, kill, err := f.filterReply("aggregate", "crm", nil,
		changeStreamReply(t, "crm.customers", changeEvent("customers"), changeEvent("customers"), changeEvent("customers")))

	require.NoError(t, err)
	require.Nil(t, kill)
	require.Len(t, batchOf(t, reply), 3)
	require.EqualValues(t, 42, cursorID(t, reply))
	require.Empty(t, f.returned.seen)
}

func TestFilterMasksDistinctObjectsUnderBothReadings(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.contacts.email", "crm.customers.contacts.*.kind"),
	})
	distinct := marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "contacts.0"}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "values", Value: bson.A{
		bson.D{{Key: "email", Value: "ana@acme.com"}, {Key: "kind", Value: "work"}, {Key: "phone", Value: "555"}},
	}}})

	filtered, _, err := f.filterReply("distinct", "crm", distinct, reply)

	require.NoError(t, err)
	out := bson.Raw(filtered)
	require.True(t, isNull(t, out, "values", "0", "email"))
	require.True(t, isNull(t, out, "values", "0", "kind"))
	require.Equal(t, "555", str(out, "values", "0", "phone"))
}

func TestFilterCapsResumableFinds(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{MaxRows: 1})
	reply := marshal(t, bson.D{
		{Key: "cursor", Value: bson.D{
			{Key: "firstBatch", Value: bson.A{customer(1), customer(2), customer(3)}},
			{Key: "postBatchResumeToken", Value: bson.D{{Key: "$recordId", Value: int64(3)}}},
			{Key: "id", Value: int64(42)},
			{Key: "ns", Value: "crm.customers"},
		}},
		{Key: "ok", Value: 1.0},
	})

	filtered, kill, err := f.filterReply("find", "crm", nil, reply)

	require.NoError(t, err)
	require.NotNil(t, kill)
	require.Len(t, batchOf(t, filtered), 1)
}

func TestFilterWithholdsChangeEventFragmentsWithoutACollection(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn")})
	fragment := bson.D{
		{Key: "_id", Value: bson.D{{Key: "_data", Value: resumeToken}}},
		{Key: "splitEvent", Value: bson.D{{Key: "fragment", Value: int32(2)}, {Key: "of", Value: int32(2)}}},
		{Key: "fullDocumentBeforeChange", Value: bson.D{{Key: "ssn", Value: "123-45-6789"}}},
	}

	reply, _, err := f.filterReply("getMore", "crm", nil, changeStreamReply(t, "crm.$cmd.aggregate", fragment))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	require.True(t, isNull(t, out, "fullDocumentBeforeChange"))
	require.Equal(t, resumeToken, str(out, "_id", "_data"))
	require.EqualValues(t, 2, out.Lookup("splitEvent", "fragment").Int32())
}

func TestFilterShowsDistinctListedUnderEitherReading(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.profile.2024.ssn", "crm.customers.contacts.email"),
	})
	distinct := func(key string, values bson.A) bson.Raw {
		filtered, _, err := f.filterReply("distinct", "crm",
			marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: key}}),
			marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "values", Value: values}}))
		require.NoError(t, err)
		return filtered
	}

	require.Equal(t, "123-45-6789", str(distinct("profile.2024.ssn", bson.A{"123-45-6789"}), "values", "0"))
	require.Equal(t, "ana@acme.com", str(distinct("contacts.0.email", bson.A{"ana@acme.com"}), "values", "0"))
	element := distinct("contacts.0", bson.A{bson.D{{Key: "email", Value: "ana@acme.com"}, {Key: "kind", Value: "work"}}})
	require.Equal(t, "ana@acme.com", str(element, "values", "0", "email"))
	require.True(t, isNull(t, element, "values", "0", "kind"))
}

func TestFilterMatchesDottedKeysAsPaths(t *testing.T) {
	doc := bson.D{{Key: "address.street", Value: "1 Main St"}, {Key: "address.country", Value: "PT"}}

	masked, _, err := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.address.street"),
	}).filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, doc))
	require.NoError(t, err)
	require.True(t, isNull(t, batchOf(t, masked)[0], "address.street"))
	require.Equal(t, "PT", str(batchOf(t, masked)[0], "address.country"))

	shown, _, err := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.address.country"),
	}).filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, doc))
	require.NoError(t, err)
	require.True(t, isNull(t, batchOf(t, shown)[0], "address.street"))
	require.Equal(t, "PT", str(batchOf(t, shown)[0], "address.country"))
}

func TestFilterBuildsPathsOnlyWhileRulesApply(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn")})
	items := bson.A{}
	for range 100 {
		items = append(items, bson.D{{Key: "name", Value: "Ana"}})
	}
	doc := bson.D{{Key: strings.Repeat("k.", 250) + "k", Value: items}}

	allocs := testing.AllocsPerRun(10, func() {
		f.walkValue(doc, "crm", "customers", nil, masking.FieldDescend, true)
	})

	require.Less(t, allocs, 10.0)
}

func TestFilterReadsDottedKeysAsOneFieldToo(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.*.ssn")})
	doc := bson.D{{Key: "profile.info", Value: bson.D{{Key: "ssn", Value: "123-45-6789"}, {Key: "name", Value: "Ana"}}}}

	reply, _, err := f.filterReply("find", "crm", nil, cursorReply(t, "firstBatch", 0, doc))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	require.True(t, isNull(t, out, "profile.info", "ssn"))
	require.Equal(t, "Ana", str(out, "profile.info", "name"))
}

func TestFilterDecidesFieldsBeforeMaskingTheirKeys(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`apiKey`)}),
		ColumnRules:  rules(t, masking.ColumnModeMaskListed, "crm.customers.contacts.apiKey"),
	})
	distinct := marshal(t, bson.D{{Key: "distinct", Value: "customers"}, {Key: "key", Value: "contacts.0"}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 1.0}, {Key: "values", Value: bson.A{bson.D{{Key: "apiKey", Value: "s3cr3t"}}}}})

	filtered, _, err := f.filterReply("distinct", "crm", distinct, reply)

	require.NoError(t, err)
	require.True(t, isNull(t, bson.Raw(filtered), "values", "0", "[MASKED]"))
}

func TestFilterLeavesIndexListsAlone(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name"),
		MaxRows:     1,
	})
	indexes := []bson.D{
		{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "_id", Value: int32(1)}}}, {Key: "name", Value: "_id_"}},
		{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "email", Value: int32(1)}}}, {Key: "name", Value: "email_1"}},
	}

	reply, kill, err := f.filterReply("listIndexes", "crm", nil, cursorReply(t, "firstBatch", 0, indexes...))

	require.NoError(t, err)
	require.Nil(t, kill)
	out := batchOf(t, reply)
	require.Len(t, out, 2)
	require.EqualValues(t, 2, out[1].Lookup("v").Int32())
	require.EqualValues(t, 1, out[1].Lookup("key", "email").Int32())
	require.Equal(t, "email_1", str(out[1], "name"))
}

func TestFilterTreatsBulkWriteResultsAsWriteErrors(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		OutputMasker: masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`ana@acme\.com`)}),
		ColumnRules:  rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name"),
		MaxRows:      1,
	})
	results := bson.A{
		bson.D{{Key: "ok", Value: 1.0}, {Key: "idx", Value: int32(0)}, {Key: "n", Value: int32(1)}},
		bson.D{
			{Key: "ok", Value: 0.0}, {Key: "idx", Value: int32(1)}, {Key: "code", Value: int32(11000)},
			{Key: "errmsg", Value: `E11000 duplicate key error dup key: { email: "ana@acme.com" }`},
			{Key: "keyValue", Value: bson.D{{Key: "email", Value: "ana@acme.com"}}},
		},
	}
	reply := marshal(t, bson.D{
		{Key: "cursor", Value: bson.D{{Key: "id", Value: int64(0)}, {Key: "firstBatch", Value: results}, {Key: "ns", Value: "admin.$cmd.bulkWrite"}}},
		{Key: "nErrors", Value: int32(1)},
		{Key: "nInserted", Value: int32(1)},
		{Key: "ok", Value: 1.0},
	})

	command := marshal(t, bson.D{
		{Key: "bulkWrite", Value: int32(1)},
		{Key: "ops", Value: bson.A{
			bson.D{{Key: "insert", Value: int32(0)}, {Key: "document", Value: bson.D{{Key: "email", Value: "bo@acme.com"}}}},
			bson.D{{Key: "insert", Value: int32(0)}, {Key: "document", Value: bson.D{{Key: "email", Value: "ana@acme.com"}}}},
		}},
		{Key: "nsInfo", Value: bson.A{bson.D{{Key: "ns", Value: "crm.customers"}}}},
	})

	filtered, _, err := f.filterReply("bulkWrite", "admin", command, reply)

	require.NoError(t, err)
	out := batchOf(t, filtered)
	require.Len(t, out, 2)
	require.EqualValues(t, 1, out[0].Lookup("n").Int32())
	require.EqualValues(t, 11000, out[1].Lookup("code").Int32())
	require.Equal(t, `E11000 duplicate key error dup key: { email: "[MASKED]" }`, str(out[1], "errmsg"))
	require.Equal(t, "[MASKED]", str(out[1], "keyValue", "email"))
}

func TestFilterShowsTotalsOfCountingAggregations(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	aggregate := func(stage bson.D, result bson.D) bson.Raw {
		command := marshal(t, bson.D{
			{Key: "aggregate", Value: "customers"},
			{Key: "pipeline", Value: bson.A{bson.D{{Key: "$match", Value: bson.D{}}}, stage}},
		})
		reply, _, err := f.filterReply("aggregate", "crm", command, cursorReply(t, "firstBatch", 0, result))
		require.NoError(t, err)
		return batchOf(t, reply)[0]
	}
	countBy := func(id any) bson.D {
		return bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: id}, {Key: "n", Value: bson.D{{Key: "$sum", Value: int32(1)}}}}}}
	}

	counted := aggregate(countBy(int32(1)), bson.D{{Key: "_id", Value: int32(1)}, {Key: "n", Value: int32(20)}})
	require.EqualValues(t, 20, counted.Lookup("n").Int32())

	total := aggregate(bson.D{{Key: "$count", Value: "total"}}, bson.D{{Key: "total", Value: int32(20)}})
	require.EqualValues(t, 20, total.Lookup("total").Int32())

	grouped := aggregate(countBy("$ssn"), bson.D{{Key: "_id", Value: "123-45-6789"}, {Key: "n", Value: int32(1)}})
	require.True(t, isNull(t, grouped, "_id"))
}

func TestFilterWithholdsValuesValidationErrorsQuote(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.orders.ssn")})
	failure := bson.D{
		{Key: "operatorName", Value: "pattern"},
		{Key: "reason", Value: "regular expression did not match"},
		{Key: "consideredValue", Value: "999-88-7701"},
	}
	errInfo := bson.D{{Key: "details", Value: bson.D{{Key: "schemaRulesNotSatisfied", Value: bson.A{bson.D{
		{Key: "propertiesNotSatisfied", Value: bson.A{bson.D{{Key: "propertyName", Value: "ssn"}, {Key: "details", Value: bson.A{failure}}}}},
	}}}}}}
	reply := marshal(t, bson.D{
		{Key: "n", Value: int32(0)},
		{Key: "writeErrors", Value: bson.A{bson.D{
			{Key: "index", Value: int32(0)},
			{Key: "code", Value: int32(121)},
			{Key: "errmsg", Value: "Document failed validation"},
			{Key: "errInfo", Value: errInfo},
		}}},
		{Key: "ok", Value: 1.0},
	})

	filtered, _, err := f.filterReply("update", "crm", nil, reply)

	require.NoError(t, err)
	property := bson.Raw(filtered).Lookup("writeErrors", "0", "errInfo", "details", "schemaRulesNotSatisfied", "0", "propertiesNotSatisfied", "0").Document()
	require.Equal(t, "ssn", str(property, "propertyName"))
	require.Equal(t, "regular expression did not match", str(property, "details", "0", "reason"))
	require.True(t, isNull(t, property, "details", "0", "consideredValue"))
}

func TestFilterShowOnlyMasksFieldsACommandComputes(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{
		ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id", "crm.customers.name", "crm.customers.address", "crm.customers.contacts.kind"),
	})
	run := func(cmd string, command, doc bson.D) bson.Raw {
		t.Helper()
		reply, _, err := f.filterReply(cmd, "crm", marshal(t, command), cursorReply(t, "firstBatch", 0, doc))
		require.NoError(t, err)
		return batchOf(t, reply)[0]
	}
	aggregate := func(stage bson.D) bson.D {
		return bson.D{{Key: "aggregate", Value: "customers"}, {Key: "pipeline", Value: bson.A{stage}}}
	}
	find := func(projection bson.D) bson.D {
		return bson.D{{Key: "find", Value: "customers"}, {Key: "projection", Value: projection}}
	}
	ssn := "123-45-6789"
	named := bson.D{{Key: "_id", Value: int32(1)}, {Key: "name", Value: ssn}}

	renamed := run("aggregate", aggregate(bson.D{{Key: "$project", Value: bson.D{{Key: "name", Value: "$ssn"}}}}), named)
	require.True(t, isNull(t, renamed, "name"), "a listed name doesn't show a value taken from another field")
	require.EqualValues(t, 1, renamed.Lookup("_id").Int32())

	kept := run("aggregate", aggregate(bson.D{{Key: "$project", Value: bson.D{{Key: "name", Value: int32(1)}}}}), customer(1))
	require.Equal(t, "Ana", str(kept, "name"))

	withZip := customer(1)
	withZip[3].Value = append(withZip[3].Value.(bson.D), bson.E{Key: "zip", Value: ssn})
	added := run("aggregate", aggregate(bson.D{{Key: "$addFields", Value: bson.D{{Key: "address.zip", Value: "$ssn"}}}}), withZip)
	require.True(t, isNull(t, added, "address", "zip"))
	require.Equal(t, "1 Main St", str(added, "address", "street"), "the listed field's own subfields still show")

	grouped := run("aggregate", aggregate(bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$ssn"}}}}), bson.D{{Key: "_id", Value: ssn}})
	require.True(t, isNull(t, grouped, "_id"))

	lookup := bson.D{{Key: "from", Value: "secrets"}, {Key: "localField", Value: "_id"}, {Key: "foreignField", Value: "owner"}, {Key: "as", Value: "contacts"}}
	joined := run("aggregate", aggregate(bson.D{{Key: "$lookup", Value: lookup}}),
		bson.D{{Key: "_id", Value: int32(1)}, {Key: "contacts", Value: bson.A{bson.D{{Key: "kind", Value: "hunter2"}}}}})
	require.True(t, isNull(t, joined, "contacts"), "joined documents come from another collection")

	projected := run("find", find(bson.D{{Key: "name", Value: "$ssn"}}), named)
	require.True(t, isNull(t, projected, "name"))

	matched := run("find", find(bson.D{{Key: "contacts", Value: bson.D{{Key: "$elemMatch", Value: bson.D{{Key: "kind", Value: "work"}}}}}}), customer(1))
	require.Equal(t, "work", str(matched, "contacts", "0", "kind"))

	modified, _, err := f.filterReply("findAndModify", "crm",
		marshal(t, bson.D{{Key: "findAndModify", Value: "customers"}, {Key: "fields", Value: bson.D{{Key: "name", Value: "$ssn"}}}}),
		marshal(t, bson.D{{Key: "value", Value: named}, {Key: "ok", Value: 1.0}}))
	require.NoError(t, err)
	require.True(t, isNull(t, modified, "value", "name"))
}

func TestFilterShowOnlyMasksComputedFieldsInLaterBatches(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id", "crm.customers.name")})
	aggregate := marshal(t, bson.D{
		{Key: "aggregate", Value: "customers"},
		{Key: "pipeline", Value: bson.A{bson.D{{Key: "$set", Value: bson.D{{Key: "name", Value: "$ssn"}}}}}},
	})
	getMore := marshal(t, bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}})
	named := bson.D{{Key: "_id", Value: int32(1)}, {Key: "name", Value: "123-45-6789"}}

	first, _, err := f.filterReply("aggregate", "crm", aggregate, cursorReply(t, "firstBatch", 42, named))
	require.NoError(t, err)
	require.True(t, isNull(t, batchOf(t, first)[0], "name"))

	next, _, err := f.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 42, named))
	require.NoError(t, err)
	require.True(t, isNull(t, batchOf(t, next)[0], "name"), "a getMore is filtered by its cursor's command")

	last, _, err := f.filterReply("getMore", "crm", getMore, cursorReply(t, "nextBatch", 0, named))
	require.NoError(t, err)
	require.True(t, isNull(t, batchOf(t, last)[0], "name"))
	require.Empty(t, f.returned.computed, "a finished cursor's fields are forgotten")
}

func TestFilterShowOnlyMasksFieldsAChangeStreamPipelineAdds(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id", "crm.customers.name")})
	watch := marshal(t, bson.D{
		{Key: "aggregate", Value: "customers"},
		{Key: "pipeline", Value: bson.A{
			bson.D{{Key: "$changeStream", Value: bson.D{}}},
			bson.D{{Key: "$addFields", Value: bson.D{{Key: "name", Value: "$fullDocument.ssn"}}}},
		}},
	})
	event := changeEvent("customers", bson.E{Key: "fullDocument", Value: customer(1)}, bson.E{Key: "name", Value: "123-45-6789"})

	reply, _, err := f.filterReply("aggregate", "crm", watch, changeStreamReply(t, "crm.customers", event))

	require.NoError(t, err)
	out := batchOf(t, reply)[0]
	require.True(t, isNull(t, out, "name"))
	require.Equal(t, resumeToken, str(out, "_id", "_data"))
	require.Equal(t, "insert", str(out, "operationType"))
}

func TestFilterMatchesManyComputedFieldsInLinearTime(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers._id")})
	const fields = 100000
	set := make(bson.D, 0, fields)
	doc := make(bson.D, 0, fields)
	for i := range fields {
		key := "f" + strconv.Itoa(i)
		set = append(set, bson.E{Key: key, Value: "$_id"})
		doc = append(doc, bson.E{Key: key, Value: int32(1)})
	}
	command := marshal(t, bson.D{{Key: "aggregate", Value: "customers"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$set", Value: set}}}}})
	reply := cursorReply(t, "firstBatch", 0, doc)

	done := make(chan error, 1)
	go func() {
		_, _, err := f.filterReply("aggregate", "crm", command, reply)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("a pipeline that computes many fields shouldn't make each field cost a pass over all of them")
	}
}

func TestFilterHidesValuesInErrorsButNotWhatTheRequestSent(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	fail := func(command bson.D, reply bson.D) bson.Raw {
		filtered, _, err := f.filterReply(command[0].Key, "crm", marshal(t, command), marshal(t, reply))
		require.NoError(t, err)
		return filtered
	}

	out := fail(
		bson.D{{Key: "aggregate", Value: "customers"}, {Key: "pipeline", Value: bson.A{
			bson.D{{Key: "$project", Value: bson.D{{Key: "n", Value: bson.D{{Key: "$toInt", Value: "$ssn"}}}}}},
		}}},
		bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(241)}, {Key: "errmsg", Value: "Executor error during " +
			"aggregate command on namespace: crm.customers :: caused by :: Failed to parse number '123-45-6789' in $convert"}})
	require.Equal(t, "Executor error during aggregate command on namespace: crm.customers :: caused by :: "+
		"Failed to parse number '[MASKED]' in $convert", str(out, "errmsg"))

	out = fail(
		bson.D{{Key: "aggregate", Value: "customers"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$lokup", Value: bson.D{}}}}}},
		bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(40324)}, {Key: "errmsg", Value: "Unrecognized pipeline stage name: '$lokup'"}})
	require.Equal(t, "Unrecognized pipeline stage name: '$lokup'", str(out, "errmsg"))

	// On MongoDB 8.0 and older, an update's error doesn't say it read documents, and the key that collided can hold
	// values from fields the request never named.
	out = fail(
		bson.D{{Key: "update", Value: "customers"}, {Key: "updates", Value: bson.A{bson.D{
			{Key: "q", Value: bson.D{{Key: "name", Value: "Ana"}}},
			{Key: "u", Value: bson.A{bson.D{{Key: "$set", Value: bson.D{
				{Key: "email", Value: "$ssn"}, {Key: "joined", Value: int32(2024)},
			}}}}},
		}}}},
		bson.D{{Key: "n", Value: int32(0)}, {Key: "ok", Value: 1.0}, {Key: "writeErrors", Value: bson.A{bson.D{
			{Key: "index", Value: int32(0)}, {Key: "code", Value: int32(11000)},
			{Key: "errmsg", Value: `E11000 duplicate key error collection: crm.customers index: email_1 dup key: { email: "123-45-6789" }`},
			{Key: "keyValue", Value: bson.D{
				{Key: "email", Value: "123-45-6789"}, {Key: "joined", Value: int32(2024)}, {Key: "pin", Value: int32(4321)},
				{Key: "rank", Value: int32(1)},
			}},
		}}}})
	require.Equal(t, `E11000 duplicate key error collection: crm.customers index: [MASKED] dup key: { email: "[MASKED]" }`,
		str(out, "writeErrors", "0", "errmsg"))
	require.Equal(t, masking.Placeholder, str(out, "writeErrors", "0", "keyValue", "email"))
	require.EqualValues(t, 2024, out.Lookup("writeErrors", "0", "keyValue", "joined").Int32(), "the request sent this number")
	require.True(t, isNull(t, out, "writeErrors", "0", "keyValue", "pin"), "a placeholder would change the field's type")
	require.True(t, isNull(t, out, "writeErrors", "0", "keyValue", "rank"), "the request's array indexes aren't numbers it sent")

	// A $merge copies documents the request never named, and its error says it read them.
	out = fail(
		bson.D{{Key: "aggregate", Value: "customers"}, {Key: "pipeline", Value: bson.A{
			bson.D{{Key: "$project", Value: bson.D{{Key: "_id", Value: "$ssn"}, {Key: "joined", Value: int32(2024)}}}},
			bson.D{{Key: "$merge", Value: bson.D{{Key: "into", Value: "dupes"}, {Key: "whenMatched", Value: "fail"}}}},
		}}},
		bson.D{
			{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(11000)}, {Key: "codeName", Value: "DuplicateKey"},
			{Key: "errmsg", Value: "Executor error during aggregate command on namespace: crm.customers :: caused by :: " +
				"$merge failed due to a DuplicateKey error :: caused by :: Plan executor error during update :: caused by :: " +
				`E11000 duplicate key error collection: crm.dupes index: _id_ dup key: { _id: "123-45-6789" }`},
			{Key: "keyPattern", Value: bson.D{{Key: "_id", Value: int32(1)}}},
			{Key: "keyValue", Value: bson.D{{Key: "_id", Value: "123-45-6789"}, {Key: "joined", Value: int32(2024)}}},
		})
	require.Equal(t, "Executor error during aggregate command on namespace: crm.customers :: caused by :: "+
		"$merge failed due to a DuplicateKey error :: caused by :: Plan executor error during update :: caused by :: "+
		`E11000 duplicate key error collection: [MASKED] index: _id_ dup key: { _id: "[MASKED]" }`, str(out, "errmsg"))
	require.Equal(t, masking.Placeholder, str(out, "keyValue", "_id"))
	require.True(t, isNull(t, out, "keyValue", "joined"), "the error can quote a document holding the number the request sent")
}

func TestFilterShowsNoneOfTheRequestsWordsInAnErrorFromReadingDocuments(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	// Guesses at a document's values, each of which an error quoting the value would show if the guess were right.
	guesses := bson.E{Key: "comment", Value: "123 45 6789 ana acme com"}
	for _, tc := range []struct {
		command bson.D
		errmsg  string
		want    string
	}{
		{
			bson.D{{Key: "find", Value: "customers"}, guesses},
			"Executor error during find command: crm.customers :: caused by :: Failed to parse number '123-45-6789' in $convert",
			"Executor error during find command: crm.customers :: caused by :: Failed to parse number '[MASKED]' in $convert",
		},
		{
			bson.D{{Key: "getMore", Value: int64(42)}, {Key: "collection", Value: "customers"}, guesses},
			`Executor error during getMore :: caused by :: $mergeObjects requires object inputs, but input "ana@acme.com" is of type string`,
			`Executor error during getMore :: caused by :: $mergeObjects requires object inputs, but input "[MASKED]" is of type string`,
		},
		{
			bson.D{{Key: "aggregate", Value: "customers"}, guesses},
			"PlanExecutor error during aggregation :: caused by :: Failed to parse number '123-45-6789' in $convert",
			"PlanExecutor error during aggregation :: caused by :: Failed to parse number '[MASKED]' in $convert",
		},
		{
			// MongoDB 8.0 and older don't mark a count's errors.
			bson.D{{Key: "count", Value: "customers"}, guesses},
			"Failed to parse number '123-45-6789' in $convert",
			"Failed to parse number '[MASKED]' in $convert",
		},
		{
			bson.D{{Key: "createIndexes", Value: "customers"}, guesses},
			"Index build failed: 6d131f68-9910-4f70-ab5e-613f2962adc0: Collection crm.customers ( dbc4c684-be2a-4663-9b58-c52c0930c052 ) " +
				`:: caused by :: Can't extract geo keys: { _id: 7, name: "Ana", ssn: "123-45-6789" }  Point must only contain numeric elements`,
			"Index build failed: 6d131f68-9910-4f70-ab5e-613f2962adc0: Collection crm.customers ( dbc4c684-be2a-4663-9b58-c52c0930c052 ) " +
				`:: caused by :: Can't extract geo keys: { _id: [MASKED], name: "[MASKED]", [MASKED]: "[MASKED]" }  Point must only contain numeric elements`,
		},
	} {
		reply := marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(241)}, {Key: "errmsg", Value: tc.errmsg}})
		out, _, err := f.filterReply(tc.command[0].Key, "crm", marshal(t, tc.command), reply)
		require.NoError(t, err)
		require.Equal(t, tc.want, str(out, "errmsg"), tc.command[0].Key)
	}
}

func TestFilterKeepsTheDocumentsAnInsertSendsInAnError(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	// Drivers send an insert's documents in a sequence beside the command, which the bridge merges into it.
	command, err := mergeDocumentSequences(
		marshal(t, bson.D{{Key: "insert", Value: "customers"}, {Key: "ordered", Value: true}}),
		[]documentSequence{{Identifier: "documents", Documents: []bson.Raw{
			marshal(t, bson.D{{Key: "_id", Value: int32(7)}, {Key: "email", Value: "alice@example.com"}}),
		}}})
	require.NoError(t, err)
	reply := marshal(t, bson.D{{Key: "n", Value: int32(0)}, {Key: "ok", Value: 1.0}, {Key: "writeErrors", Value: bson.A{bson.D{
		{Key: "index", Value: int32(0)}, {Key: "code", Value: int32(11000)},
		{Key: "errmsg", Value: `E11000 duplicate key error collection: crm.customers index: _id_ dup key: { email: "alice@example.com" }`},
		{Key: "keyValue", Value: bson.D{{Key: "email", Value: "alice@example.com"}}},
	}}}})

	out, _, err := f.filterReply("insert", "crm", command, reply)
	require.NoError(t, err)
	require.Equal(t, `E11000 duplicate key error collection: crm.customers index: _id_ dup key: { email: "alice@example.com" }`,
		str(out, "writeErrors", "0", "errmsg"))
	require.Equal(t, "alice@example.com", str(out, "writeErrors", "0", "keyValue", "email"))
}

func TestFilterReadsTheWordsOfARequestOnlyUpToTheLimit(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	note := strings.Repeat("filler ", requestWordsLimit/len("filler ")) + "qzfarword"
	command := marshal(t, bson.D{{Key: "insert", Value: "customers"}, {Key: "documents", Value: bson.A{
		bson.D{{Key: "_id", Value: "qznearword"}, {Key: "note", Value: note}},
	}}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(2)}, {Key: "errmsg", Value: "qznearword qzfarword"}})

	out, _, err := f.filterReply("insert", "crm", command, reply)
	require.NoError(t, err)
	require.Equal(t, "qznearword [MASKED]", str(out, "errmsg"))
}

func TestFilterLetsGoOfTheRequestOnceItsReplyIsFiltered(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	command := marshal(t, bson.D{{Key: "insert", Value: "customers"}, {Key: "documents", Value: bson.A{bson.D{{Key: "_id", Value: "a"}}}}})
	reply := marshal(t, bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(2)}, {Key: "errmsg", Value: "bad a"}})

	_, _, err := f.filterReply("insert", "crm", command, reply)
	require.NoError(t, err)
	require.Nil(t, f.command, "the request would stay in memory until the next reply")
	require.Nil(t, f.commandWords)
}

func TestFilterKeepsTheNamesAnErrorStatesButNotTheKeyValues(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	command := marshal(t, bson.D{{Key: "aggregate", Value: "customers"}, {Key: "pipeline", Value: bson.A{
		bson.D{{Key: "$project", Value: bson.D{{Key: "_id", Value: int32(0)}, {Key: "score", Value: "$pin"}}}},
		bson.D{{Key: "$merge", Value: bson.D{{Key: "into", Value: "scores"}, {Key: "whenMatched", Value: "fail"}}}},
	}}})
	reply := marshal(t, bson.D{
		{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(11000)}, {Key: "codeName", Value: "DuplicateKey"},
		{Key: "errmsg", Value: "$merge failed due to a DuplicateKey error :: caused by :: E11000 duplicate key error " +
			"collection: crm.scores index: rank_1 dup key: { rank: 1 }"},
		{Key: "keyPattern", Value: bson.D{{Key: "rank", Value: int32(1)}}},
		{Key: "keyValue", Value: bson.D{{Key: "rank", Value: int32(1)}}},
	})

	out, _, err := f.filterReply("aggregate", "crm", command, reply)
	require.NoError(t, err)
	require.Equal(t, "$merge failed due to a DuplicateKey error :: caused by :: E11000 duplicate key error "+
		"collection: crm.scores index: [MASKED] dup key: { rank: [MASKED] }", str(out, "errmsg"))
	require.True(t, isNull(t, out, "keyValue", "rank"))
}

func TestFilterHidesValuesInTheErrorOfAnExplainedQuery(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	command := marshal(t, bson.D{
		{Key: "explain", Value: bson.D{
			{Key: "find", Value: "customers"},
			{Key: "filter", Value: bson.D{{Key: "$expr", Value: bson.D{{Key: "$eq", Value: bson.A{
				bson.D{{Key: "$toInt", Value: "$ssn"}}, int32(1),
			}}}}}},
			{Key: "comment", Value: "123 45 6789"},
		}},
		{Key: "verbosity", Value: "executionStats"},
	})
	reply := marshal(t, bson.D{
		{Key: "queryPlanner", Value: bson.D{{Key: "namespace", Value: "crm.customers"}}},
		{Key: "executionStats", Value: bson.D{
			{Key: "executionSuccess", Value: false},
			{Key: "errorMessage", Value: "Failed to parse number '123-45-6789' in $convert with no onError value: " +
				"Did not consume whole string."},
			{Key: "errorCode", Value: int32(241)},
		}},
		{Key: "ok", Value: 1.0},
	})

	out, _, err := f.filterReply("explain", "crm", command, reply)
	require.NoError(t, err)
	require.Equal(t, "Failed to parse number '[MASKED]' in $convert with no onError value: Did not consume whole string.",
		str(out, "executionStats", "errorMessage"))
	require.Equal(t, "crm.customers", str(out, "queryPlanner", "namespace"))
}

func TestFilterRefusesTheServerLogOnlyWithColumnRules(t *testing.T) {
	getLog := func(which any) bson.Raw {
		return marshal(t, bson.D{{Key: "getLog", Value: which}, {Key: "$db", Value: "admin"}})
	}
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeMaskListed, "crm.customers.ssn")})
	require.True(t, f.readsServerLog(getLog("global")))
	require.True(t, f.readsServerLog(getLog(int32(1))), "the server refuses anything but a log's name anyway")
	require.False(t, f.readsServerLog(getLog("startupWarnings")), "mongosh reads these when it connects")
	require.False(t, f.readsServerLog(getLog("*")))
	require.False(t, f.readsServerLog(marshal(t, bson.D{{Key: "find", Value: "getLog"}})))

	patterns := testFilter(MongoDBProxyConfig{OutputMasker: masking.NewMatcherMasker([]masking.Matcher{masking.CardNumbers()})})
	require.False(t, patterns.readsServerLog(getLog("global")), "patterns mask the log's lines like any other text")
}

func TestFilterReadsTheRequestsWordsOnlyForAnErrorThatNeedsThem(t *testing.T) {
	f := testFilter(MongoDBProxyConfig{ColumnRules: rules(t, masking.ColumnModeShowOnlyListed, "crm.customers.name")})
	f.command = marshal(t, bson.D{
		{Key: "insert", Value: "customers"}, {Key: "documents", Value: bson.A{bson.D{{Key: "name", Value: "Ana"}}}},
	})
	f.filterError(bson.D{{Key: "n", Value: int32(1)}, {Key: "ok", Value: 1.0}})
	require.Nil(t, f.commandWords, "a large insert's reply would scan the whole insert")

	f.filterError(bson.D{{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: "unknown operator: $eqq"}})
	require.NotNil(t, f.commandWords)
}
