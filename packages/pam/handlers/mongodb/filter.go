package mongodb

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// responseFilter applies an account's output masking and row cap to the replies of one client connection.
type responseFilter struct {
	masker   masking.Masker
	rules    *masking.ColumnRules
	maxRows  int
	returned *cursorCounts
	// computed holds the fields the command being answered computes. A connection gets one reply at a time.
	computed *computedFields
	// command is the request being answered and database the one it runs in, whose words an error can quote back,
	// built from them when one does.
	command      bson.Raw
	database     string
	commandWords masking.KnownWords
}

// cursorCounts holds the documents already returned per open cursor, keyed by namespace and cursor id. A
// driver can continue a cursor on any of its connections, so every connection in a session shares one.
type cursorCounts struct {
	mu   sync.Mutex
	seen map[string]int
	// capped holds the cursors the row cap stopped, which the client still sees as open so that asking for more
	// tells it why there's none. true means documents were held back, false that the last batch ended right at the
	// cap and only the server's next one shows whether any were.
	capped map[string]bool
	// computed holds the fields each cursor's command computes, which its later batches carry too.
	computed map[string]*computedFields
}

func newCursorCounts() *cursorCounts {
	return &cursorCounts{
		seen:     make(map[string]int),
		capped:   make(map[string]bool),
		computed: make(map[string]*computedFields),
	}
}

type cursorKill struct {
	database   string
	collection string
	id         int64
}

func newResponseFilter(config MongoDBProxyConfig, counts *cursorCounts) *responseFilter {
	if config.OutputMasker == nil && config.ColumnRules == nil && config.MaxRows <= 0 {
		return nil
	}
	if counts == nil {
		counts = newCursorCounts()
	}
	return &responseFilter{
		masker:   config.OutputMasker,
		rules:    config.ColumnRules,
		maxRows:  config.MaxRows,
		returned: counts,
	}
}

// filterReply rewrites a reply body, returning the server cursor to close when the row cap cut it short.
func (f *responseFilter) filterReply(cmdName, dbName string, command, reply bson.Raw) (bson.Raw, *cursorKill, error) {
	var body bson.D
	if err := bson.Unmarshal(reply, &body); err != nil {
		return nil, nil, fmt.Errorf("could not read the reply: %w", err)
	}
	f.command, f.database, f.commandWords = command, dbName, nil
	// The request is a slice of the client's whole message, which can be a large insert.
	defer func() { f.command, f.commandWords = nil, nil }()

	cmd := strings.ToLower(cmdName)
	if cmd == "getmore" {
		if answer, kill, ok := f.answerCappedCursor(dbName, command, body); ok {
			filtered, err := bson.Marshal(answer)
			if err != nil {
				return nil, nil, fmt.Errorf("could not rebuild the reply: %w", err)
			}
			return filtered, kill, nil
		}
	}

	f.computed = nil
	if f.rules != nil && f.rules.ShowOnly() {
		f.computed = commandComputedFields(cmd, command)
	}

	var kill *cursorKill
	f.forgetClosedCursors(cmd, dbName, command, body)
	for i, elem := range body {
		switch {
		case elem.Key == "cursor":
			cursor, ok := elem.Value.(bson.D)
			if !ok {
				return nil, nil, errors.New("the reply has a malformed cursor")
			}
			// A final getMore reply carries id 0, so the cursor it continues is named by the request.
			requestCursor := int64(-1)
			if cmd == "getmore" {
				if id, ok := command.Lookup("getMore").AsInt64OK(); ok {
					requestCursor = id
				}
			}
			var err error
			if kill, err = f.filterCursor(cursor, requestCursor, describesData(cmd, command)); err != nil {
				return nil, nil, err
			}
		case elem.Key == "value" && cmd == "findandmodify":
			collection := commandCollection(command)
			body[i].Value = f.walkValue(elem.Value, dbName, collection, nil, masking.FieldDescend, f.appliesRules(collection))
		case elem.Key == "values" && cmd == "distinct":
			values, ok := elem.Value.(bson.A)
			if !ok {
				return nil, nil, errors.New("the reply has malformed distinct values")
			}
			collection := commandCollection(command)
			if f.rules != nil && collection == "" {
				// distinct can name its collection by UUID, which rules can't match.
				return nil, nil, errors.New("cannot apply field masking without a collection name")
			}
			key, _ := command.Lookup("key").StringValueOK()
			applyRules := f.appliesRules(collection)
			if f.maxRows > 0 && len(values) > f.maxRows {
				values = values[:f.maxRows]
			}
			for j, value := range values {
				values[j] = f.walkDotted(value, dbName, collection, key, applyRules)
			}
			body[i].Value = values
		case elem.Key == "inprog" && cmd == "currentop":
			// currentOp shows other clients' commands, literal values included.
			if f.masker != nil {
				body[i].Value = f.walkValue(elem.Value, "", "", nil, masking.FieldVisible, false)
			}
		case elem.Key == "writeErrors":
			// A duplicate key error quotes the value that collided.
			if errs, ok := elem.Value.(bson.A); ok {
				for j, writeErr := range errs {
					if doc, ok := writeErr.(bson.D); ok {
						errs[j] = f.filterError(doc)
					}
				}
			}
		case elem.Key == "writeConcernError":
			if doc, ok := elem.Value.(bson.D); ok {
				body[i].Value = f.filterError(doc)
			}
		case elem.Key == "errmsg", elem.Key == "keyValue", elem.Key == "errInfo", replyProtocolFields[elem.Key]:
			// filterError masks the error fields below, and drivers act on the protocol ones.
		default:
			if f.rules != nil {
				body[i].Value = maskErrorMessages(elem.Value)
			}
			if f.masker != nil {
				// Any other field can quote stored values, such as getLog's lines or the query in an explain plan.
				body[i].Value = f.maskStrings(body[i].Value)
			}
		}
	}
	body = f.filterError(body)

	filtered, err := bson.Marshal(body)
	if err != nil {
		return nil, nil, fmt.Errorf("could not rebuild the reply: %w", err)
	}
	return filtered, kill, nil
}

// requestCursor is the cursor a getMore continues, or -1 for a command that opens one. metadata marks a cursor
// that describes the data rather than returning it, which field rules and the row cap leave alone.
func (f *responseFilter) filterCursor(cursor bson.D, requestCursor int64, metadata bool) (*cursorKill, error) {
	var ns string
	var id int64
	batchIndex := -1
	idIndex := -1
	changeStream := false
	for i, elem := range cursor {
		switch elem.Key {
		case "ns":
			ns, _ = elem.Value.(string)
		case "id":
			idIndex = i
			switch v := elem.Value.(type) {
			case int64:
				id = v
			case int32:
				id = int64(v)
			}
		case "firstBatch", "nextBatch":
			batchIndex = i
		case "postBatchResumeToken":
			// Only a change stream cursor carries one.
			changeStream = true
		}
	}
	if batchIndex < 0 {
		return nil, nil
	}
	batch, ok := cursor[batchIndex].Value.(bson.A)
	if !ok {
		return nil, errors.New("the reply has a malformed cursor batch")
	}

	database, collection, _ := strings.Cut(ns, ".")
	// A client bulkWrite reports each operation's result in a cursor of its own.
	writeResults := collection == "$cmd.bulkWrite"
	isMetadata := metadata || writeResults || isMetadataNamespace(collection)
	applyRules := f.rules != nil && !isMetadata

	cursorID := id
	if requestCursor >= 0 {
		cursorID = requestCursor
	}
	key := fmt.Sprintf("%s\x00%d", ns, cursorID)
	// open reports whether the client can still get documents from the cursor through the filter.
	open := id != 0

	var kill *cursorKill
	// A change stream runs until the client closes it, so the cap would end the stream rather than limit a result.
	// A resumable find also carries a postBatchResumeToken, so only a batch of change events skips the cap.
	if f.maxRows > 0 && !isMetadata && !(changeStream && allChangeEvents(batch)) {
		f.returned.mu.Lock()
		seen := f.returned.seen[key]
		heldBack := false
		if remaining := max(f.maxRows-seen, 0); len(batch) > remaining {
			batch = batch[:remaining]
			heldBack = true
		}
		seen += len(batch)
		delete(f.returned.seen, key)
		switch {
		case seen < f.maxRows && id != 0:
			f.returned.seen[key] = seen
		case heldBack && idIndex >= 0:
			open = false
			if id == 0 {
				// The server already finished the cursor, so the client gets one of its own to ask for more on.
				id = rand.Int64N(math.MaxInt64) + 1
				cursor[idIndex].Value = id
			} else {
				kill = &cursorKill{database: database, collection: collection, id: id}
			}
			f.returned.capped[fmt.Sprintf("%s\x00%d", ns, id)] = true
		case id != 0:
			open = false
			f.returned.capped[key] = false
		}
		f.returned.mu.Unlock()
	}

	if applyRules && f.rules.ShowOnly() {
		f.returned.mu.Lock()
		if requestCursor >= 0 {
			f.computed = f.returned.computed[key]
		}
		delete(f.returned.computed, key)
		if open && f.computed != nil {
			f.returned.computed[key] = f.computed
		}
		f.returned.mu.Unlock()
	}

	for i, doc := range batch {
		if result, ok := doc.(bson.D); ok && writeResults {
			batch[i] = f.filterError(result)
			continue
		}
		if event, ok := doc.(bson.D); ok && changeStream && isChangeEvent(event) {
			batch[i] = f.filterChangeEvent(event, database, collection)
			continue
		}
		batch[i] = f.walkValue(doc, database, collection, nil, masking.FieldDescend, applyRules)
	}
	cursor[batchIndex].Value = batch
	return kill, nil
}

// isChangeEvent reports whether a change stream document still has its resume token in _id, which the server
// doesn't let a pipeline change.
func isChangeEvent(doc bson.D) bool {
	for _, elem := range doc {
		if elem.Key == "_id" {
			token, ok := elem.Value.(bson.D)
			return ok && len(token) > 0 && token[0].Key == "_data"
		}
	}
	return false
}

func allChangeEvents(batch bson.A) bool {
	for _, doc := range batch {
		if event, ok := doc.(bson.D); !ok || !isChangeEvent(event) {
			return false
		}
	}
	return true
}

// filterChangeEvent applies the field rules to the documents a change event carries. The fields that describe
// the event pass unchanged, since the driver resumes the stream from the token in _id.
func (f *responseFilter) filterChangeEvent(event bson.D, database, collection string) bson.D {
	known := true
	if strings.HasPrefix(collection, "$cmd.") {
		// A database or cluster-wide stream names each event's collection in ns, which a large event split into
		// fragments carries in only one of them.
		var db, coll string
		if db, coll, known = changeEventNamespace(event); known {
			database, collection = db, coll
		}
	}
	applyRules := f.appliesRules(collection)
	for i, elem := range event {
		switch {
		case changeEventEnvelope[elem.Key]:
		case !known && f.rules != nil:
			// Without the collection no rule can be matched, so the event's document parts are withheld.
			event[i].Value = nil
		case elem.Key == "fullDocument", elem.Key == "fullDocumentBeforeChange", elem.Key == "documentKey":
			event[i].Value = f.walkValue(elem.Value, database, collection, nil, masking.FieldDescend, applyRules)
		case elem.Key == "updateDescription":
			if desc, ok := elem.Value.(bson.D); ok {
				event[i].Value = f.filterUpdateDescription(desc, database, collection, applyRules)
			} else {
				f.walkField(&event[i], database, collection, nil, applyRules)
			}
		default:
			// Anything else, such as a field the client's pipeline added, is decided like a document field.
			f.walkField(&event[i], database, collection, nil, applyRules)
		}
	}
	return event
}

// changeEventEnvelope lists the change event fields that describe the event rather than hold document data.
var changeEventEnvelope = map[string]bool{
	"_id": true, "operationType": true, "clusterTime": true, "wallTime": true, "ns": true, "to": true, "lsid": true,
	"txnNumber": true, "collectionUUID": true, "splitEvent": true, "nsType": true,
}

func changeEventNamespace(event bson.D) (string, string, bool) {
	for _, elem := range event {
		if elem.Key != "ns" {
			continue
		}
		ns, _ := elem.Value.(bson.D)
		var database, collection string
		for _, part := range ns {
			switch part.Key {
			case "db":
				database, _ = part.Value.(string)
			case "coll":
				collection, _ = part.Value.(string)
			}
		}
		return database, collection, database != "" && collection != ""
	}
	return "", "", false
}

// filterUpdateDescription masks the new values an update event lists in updatedFields, each named by its dotted
// path. The other parts name fields rather than hold their values, so only the pattern masker reads them.
func (f *responseFilter) filterUpdateDescription(desc bson.D, database, collection string, applyRules bool) bson.D {
	for i, elem := range desc {
		fields, ok := elem.Value.(bson.D)
		if elem.Key != "updatedFields" || !ok {
			if f.masker != nil {
				desc[i].Value = f.maskStrings(elem.Value)
			}
			continue
		}
		for j, field := range fields {
			fields[j].Value = f.walkDotted(field.Value, database, collection, field.Key, applyRules)
			if f.masker != nil {
				fields[j].Key = f.masker.MaskString(field.Key)
			}
		}
	}
	return desc
}

// walkDotted walks a value named by a dotted path, such as a distinct key or an updated field. A numeric
// segment is an array index or an object key named like one, so the path is read both ways.
func (f *responseFilter) walkDotted(value any, database, collection, key string, applyRules bool) any {
	if !applyRules {
		return f.walkValue(value, database, collection, nil, masking.FieldVisible, false)
	}
	readings := [][]string{strings.Split(key, ".")}
	if stripped := fieldPath(key); len(stripped) != len(readings[0]) {
		readings = append(readings, stripped)
	}
	visibility, readings := f.decide(database, collection, readings)
	return f.walkValue(value, database, collection, readings, visibility, true)
}

// maxReadings bounds the readings kept for one field, since each dotted key below it can double them.
const maxReadings = 16

// decide combines the rules' answer for every reading of a field. In mask listed mode the field is masked if any
// reading masks it, and in show only mode it's shown if any reading lists it and the command didn't compute it.
// It returns the readings whose subfields are still to be decided.
func (f *responseFilter) decide(database, collection string, readings [][]string) (masking.FieldVisibility, [][]string) {
	showOnly := f.rules.ShowOnly()
	var descend [][]string
	for _, path := range readings {
		visibility := f.rules.Field(database, collection, path)
		if showOnly {
			computed, inside := f.computed.covers(path)
			switch {
			case computed:
				continue
			case inside && visibility == masking.FieldVisible:
				visibility = masking.FieldDescend
			}
		}
		switch visibility {
		case masking.FieldDescend:
			descend = append(descend, path)
		case masking.FieldHidden:
			if !showOnly {
				return masking.FieldHidden, nil
			}
		case masking.FieldVisible:
			if showOnly {
				return masking.FieldVisible, nil
			}
		}
	}
	switch {
	case len(descend) > maxReadings:
		return masking.FieldHidden, nil
	case len(descend) > 0:
		return masking.FieldDescend, descend
	case showOnly:
		return masking.FieldHidden, nil
	}
	return masking.FieldVisible, nil
}

// childReadings extends the readings of a field's parent, nil at the top of a document, with its key. A key
// holding dots is read both as one field, since MongoDB allows dots in a field name, and as a path, since find's
// returnKey names index keys by theirs.
func childReadings(parents [][]string, key string) [][]string {
	if parents == nil {
		parents = [][]string{nil}
	}
	keys := [][]string{{key}}
	if strings.Contains(key, ".") {
		keys = append(keys, strings.Split(key, "."))
	}
	readings := make([][]string, 0, len(parents)*len(keys))
	for _, parent := range parents {
		for _, segments := range keys {
			readings = append(readings, append(parent[:len(parent):len(parent)], segments...))
		}
	}
	return readings
}

// replyProtocolFields are the reply fields a driver acts on, which the pattern masker leaves alone.
var replyProtocolFields = map[string]bool{
	"ok": true, "code": true, "codeName": true, "errorLabels": true, "operationTime": true, "$clusterTime": true,
	"$configTime": true, "$topologyTime": true, "topologyVersion": true, "electionId": true, "opTime": true,
	"recoveryToken": true,
}

// maskStrings applies the pattern masker to the strings in a reply field the filter doesn't otherwise know,
// leaving other values alone so counts and flags keep their meaning.
func (f *responseFilter) maskStrings(value any) any {
	switch v := value.(type) {
	case string:
		return f.masker.MaskString(v)
	case bson.D:
		for i, elem := range v {
			v[i].Value = f.maskStrings(elem.Value)
		}
		return v
	case bson.A:
		for i, element := range v {
			v[i] = f.maskStrings(element)
		}
		return v
	}
	return value
}

// maskErrorMessages hides the values in the errorMessage that an explain plan's execution stats give for a query that
// failed while running, which can quote any document the query read.
func maskErrorMessages(value any) any {
	switch v := value.(type) {
	case bson.D:
		for i, elem := range v {
			if message, ok := elem.Value.(string); ok && elem.Key == "errorMessage" {
				v[i].Value = masking.MaskMessage(message)
			} else {
				v[i].Value = maskErrorMessages(elem.Value)
			}
		}
		return v
	case bson.A:
		for i, element := range v {
			v[i] = maskErrorMessages(element)
		}
		return v
	}
	return value
}

// filterError masks the parts of an error document that can quote a value: the message, and the colliding key and
// validation details a write error carries.
func (f *responseFilter) filterError(doc bson.D) bson.D {
	// The request's words, which an error about the request quotes back, such as a mistyped field. Reading them can
	// scan a large insert, so only an error field that needs them does.
	sent := func() []masking.KnownWords {
		if f.readDocuments(doc) {
			return nil
		}
		return []masking.KnownWords{f.requestWords()}
	}
	for i, elem := range doc {
		switch elem.Key {
		case "errmsg":
			message, ok := elem.Value.(string)
			if !ok {
				continue
			}
			if f.rules != nil {
				head := documentErrorHead.FindString(message)
				known := append([]masking.KnownWords{errorWords(doc)}, sent()...)
				message = head + masking.MaskMessage(message[len(head):], known...)
			}
			if f.masker != nil {
				message = f.masker.MaskString(message)
			}
			doc[i].Value = message
		case "keyValue":
			value := elem.Value
			if f.rules != nil {
				// The key can come from documents the request never named, such as those a $merge copies.
				value = maskUnknownValues(value, sent())
			}
			doc[i].Value = f.walkValue(value, "", "", nil, masking.FieldVisible, false)
		case "errInfo":
			value := elem.Value
			if f.rules != nil {
				// A validation error quotes the values it checked, which can come from fields the request never named.
				value = withholdConsideredValues(value)
			}
			doc[i].Value = f.walkValue(value, "", "", nil, masking.FieldVisible, false)
		}
	}
	return doc
}

// documentError marks an error MongoDB raised while reading stored documents, which can quote any of them, as in
// "Executor error during find command: shop.users :: caused by :: Failed to parse number '123-45-6789' ...". An index
// build reads every document in its collection.
var documentError = regexp.MustCompile(`(?i)executor error during|index build failed`)

// documentErrorHead matches the start of such an error up to its cause, naming only the command, its namespace and
// ids.
var documentErrorHead = regexp.MustCompile(`(?i)^(?:(?:plan ?)?executor error during|index build failed:)[^\n]*? :: caused by :: `)

// readDocuments reports whether an error came from reading stored documents. A client could send guesses at their
// values with the request, so such an error shows none of the request's words. MongoDB 8.0 and older mark neither a
// count's errors nor most writes', but an account that can write can copy a value somewhere visible anyway.
func (f *responseFilter) readDocuments(doc bson.D) bool {
	if strings.EqualFold(getCommandName(f.command), "count") {
		return true
	}
	for _, elem := range doc {
		if message, ok := elem.Value.(string); ok && elem.Key == "errmsg" && documentError.MatchString(message) {
			return true
		}
	}
	return false
}

// readsServerLog reports whether a command reads the server log, which keeps the errors the server records with the
// values they quote, such as a failed query's, where column rules can't find them. Patterns mask the log's lines like
// any other text. The startup warnings, which mongosh reads when it connects, and the list of logs quote no values.
func (f *responseFilter) readsServerLog(command bson.Raw) bool {
	name := getCommandName(command)
	if f.rules == nil || !strings.EqualFold(name, "getLog") {
		return false
	}
	which := getStringField(command, name)
	return which != "startupWarnings" && which != "*"
}

// errorWords returns the names an error states outside its message, which the message repeats: its code name and the
// fields of a colliding key, but not the key's values.
func errorWords(doc bson.D) masking.KnownWords {
	words := masking.KnownWords{}
	for _, elem := range doc {
		switch v := elem.Value.(type) {
		case string:
			if elem.Key == "codeName" {
				words.Add(v)
			}
		case bson.D:
			if elem.Key == "keyPattern" {
				for _, field := range v {
					words.Add(field.Key)
				}
			}
		}
	}
	return words
}

// maskUnknownValues hides the values that aren't made of known words, as MaskMessage does for the message quoting them.
func maskUnknownValues(value any, known []masking.KnownWords) any {
	switch v := value.(type) {
	case nil:
		return nil
	case bson.D:
		for i, elem := range v {
			v[i].Value = maskUnknownValues(elem.Value, known)
		}
		return v
	case bson.A:
		for i, element := range v {
			v[i] = maskUnknownValues(element, known)
		}
		return v
	case string:
		return masking.MaskMessage(v, known...)
	}
	raw, err := bson.Marshal(bson.D{{Key: "v", Value: value}})
	if err != nil {
		return nil
	}
	if text := requestValueText(bson.Raw(raw).Lookup("v")); masking.MaskMessage(text, known...) != text {
		// A placeholder would change the field's type.
		return nil
	}
	return value
}

// requestWordsLimit bounds how much of a request is read for its words, since an insert can carry many documents.
const requestWordsLimit = 1 << 20

// requestWords returns the words of the request being answered, which an error can quote back, such as a field it
// names or a value it sent.
func (f *responseFilter) requestWords() masking.KnownWords {
	if f.commandWords == nil {
		// The gateway can run the request in a database other than the one it names.
		f.commandWords = masking.NewKnownWords(f.database)
		budget := requestWordsLimit
		addRequestWords(f.commandWords, f.command, &budget)
	}
	return f.commandWords
}

func addRequestWords(words masking.KnownWords, doc bson.Raw, budget *int) {
	elems, err := doc.Elements()
	if err != nil {
		return
	}
	for _, elem := range elems {
		words.AddUpTo(elem.Key(), budget)
		addRequestValue(words, elem.Value(), budget)
	}
}

// An array's keys are its indexes, which would make every number up to its length a word of the request.
func addRequestValue(words masking.KnownWords, value bson.RawValue, budget *int) {
	if *budget <= 0 {
		return
	}
	if doc, ok := value.DocumentOK(); ok {
		addRequestWords(words, doc, budget)
		return
	}
	if array, ok := value.ArrayOK(); ok {
		values, _ := array.Values()
		for _, element := range values {
			addRequestValue(words, element, budget)
		}
		return
	}
	words.AddUpTo(requestValueText(value), budget)
}

// requestValueText writes a value with its digits as an error quotes them, which extended JSON does for all but
// strings and doubles.
func requestValueText(value bson.RawValue) string {
	if s, ok := value.StringValueOK(); ok {
		return s
	}
	if d, ok := value.DoubleOK(); ok {
		return strconv.FormatFloat(d, 'f', -1, 64)
	}
	return value.String()
}

// withholdConsideredValues drops the values a document validation error quotes, keeping the details that say
// which rule failed.
func withholdConsideredValues(value any) any {
	switch v := value.(type) {
	case bson.D:
		for i, elem := range v {
			if elem.Key == "consideredValue" || elem.Key == "consideredValues" {
				v[i].Value = nil
				continue
			}
			v[i].Value = withholdConsideredValues(elem.Value)
		}
	case bson.A:
		for i, element := range v {
			v[i] = withholdConsideredValues(element)
		}
	}
	return value
}

// forgetClosedCursors drops the counts of cursors the client closed or the server no longer has, so a
// session that opens and closes many cursors doesn't keep growing the map.
func (f *responseFilter) forgetClosedCursors(cmd, dbName string, command bson.Raw, body bson.D) {
	var ids []int64
	var collection string
	switch cmd {
	case "killcursors":
		// Only the ids the server confirms it closed, so a rejected request can't reset a live cursor's count.
		if !replyOK(body) {
			return
		}
		collection, _ = command.Lookup("killCursors").StringValueOK()
		for _, elem := range body {
			if elem.Key != "cursorsKilled" && elem.Key != "cursorsNotFound" {
				continue
			}
			killed, _ := elem.Value.(bson.A)
			for _, value := range killed {
				switch id := value.(type) {
				case int64:
					ids = append(ids, id)
				case int32:
					ids = append(ids, int64(id))
				}
			}
		}
	case "getmore":
		// Only when the server no longer has the cursor (CursorNotFound), not on any failed getMore.
		if replyOK(body) || replyCode(body) != cursorNotFoundCode {
			return
		}
		collection, _ = command.Lookup("collection").StringValueOK()
		if id, ok := command.Lookup("getMore").AsInt64OK(); ok {
			ids = append(ids, id)
		}
	default:
		return
	}
	f.returned.mu.Lock()
	defer f.returned.mu.Unlock()
	for _, id := range ids {
		key := fmt.Sprintf("%s.%s\x00%d", dbName, collection, id)
		delete(f.returned.seen, key)
		delete(f.returned.capped, key)
		delete(f.returned.computed, key)
	}
}

// answerCappedCursor answers a getMore for a cursor the row cap stopped with an error saying documents were held
// back. After a batch that ended right at the cap, it does so only if the server's next batch has any.
func (f *responseFilter) answerCappedCursor(dbName string, command bson.Raw, body bson.D) (bson.D, *cursorKill, bool) {
	id, ok := command.Lookup("getMore").AsInt64OK()
	if !ok {
		return nil, nil, false
	}
	collection, _ := command.Lookup("collection").StringValueOK()
	key := fmt.Sprintf("%s.%s\x00%d", dbName, collection, id)

	f.returned.mu.Lock()
	defer f.returned.mu.Unlock()
	heldBack, capped := f.returned.capped[key]
	if !capped {
		return nil, nil, false
	}
	var kill *cursorKill
	if !heldBack {
		size, next, ok := cursorBatch(body)
		switch {
		case !ok:
			delete(f.returned.capped, key)
			return nil, nil, false
		case size == 0:
			if next == 0 {
				delete(f.returned.capped, key)
			}
			return body, nil, true
		case next != 0:
			kill = &cursorKill{database: dbName, collection: collection, id: next}
		}
	}
	delete(f.returned.capped, key)

	noun := "documents"
	if f.maxRows == 1 {
		noun = "document"
	}
	return bson.D{
		{Key: "ok", Value: 0.0},
		{Key: "errmsg", Value: fmt.Sprintf(
			"Infisical stopped this query at %d %s (Max Rows Returned). Add a limit of %d to read the results without this error.",
			f.maxRows, noun, f.maxRows)},
	}, kill, true
}

func cursorBatch(body bson.D) (size int, nextID int64, found bool) {
	for _, elem := range body {
		cursor, ok := elem.Value.(bson.D)
		if elem.Key != "cursor" || !ok {
			continue
		}
		for _, field := range cursor {
			switch field.Key {
			case "firstBatch", "nextBatch":
				batch, ok := field.Value.(bson.A)
				if !ok {
					return 0, 0, false
				}
				size, found = len(batch), true
			case "id":
				switch v := field.Value.(type) {
				case int64:
					nextID = v
				case int32:
					nextID = int64(v)
				}
			}
		}
		return size, nextID, found
	}
	return 0, 0, false
}

const cursorNotFoundCode = 43

func replyCode(body bson.D) int64 {
	for _, elem := range body {
		if elem.Key == "code" {
			switch v := elem.Value.(type) {
			case int32:
				return int64(v)
			case int64:
				return v
			case float64:
				return int64(v)
			}
		}
	}
	return 0
}

func replyOK(body bson.D) bool {
	for _, elem := range body {
		if elem.Key == "ok" {
			switch v := elem.Value.(type) {
			case float64:
				return v == 1
			case int32:
				return v == 1
			case int64:
				return v == 1
			case bool:
				return v
			}
		}
	}
	return false
}

func (f *responseFilter) appliesRules(collection string) bool {
	return f.rules != nil && !isMetadataNamespace(collection)
}

// listCollections and listIndexes describe the database rather than return its data. A collectionless
// aggregate ($cmd.aggregate) can $lookup collection data, so it's filtered like any other cursor.
func isMetadataNamespace(collection string) bool {
	return strings.HasPrefix(collection, "$cmd.list")
}

// describesData reports whether a command's cursor describes the data rather than returning it: the index list,
// which MongoDB 8 names by the collection's own namespace rather than $cmd.listIndexes, or the total of an
// aggregation that only counts, as countDocuments runs.
func describesData(cmd string, command bson.Raw) bool {
	switch cmd {
	case "listindexes":
		return true
	case "aggregate":
		return countsOnly(command)
	}
	return false
}

// countsOnly reports whether an aggregation ends in $count, or in a $group by a literal id whose fields only sum
// numbers, so its one document holds a total rather than stored values.
func countsOnly(command bson.Raw) bool {
	pipeline, err := command.LookupErr("pipeline")
	if err != nil {
		return false
	}
	stages, ok := pipeline.ArrayOK()
	if !ok {
		return false
	}
	values, err := stages.Values()
	if err != nil || len(values) == 0 {
		return false
	}
	last, ok := values[len(values)-1].DocumentOK()
	if !ok {
		return false
	}
	stage, err := last.Elements()
	if err != nil || len(stage) != 1 {
		return false
	}
	switch stage[0].Key() {
	case "$count":
		return true
	case "$group":
		group, ok := stage[0].Value().DocumentOK()
		if !ok {
			return false
		}
		fields, err := group.Elements()
		if err != nil {
			return false
		}
		for _, field := range fields {
			value := field.Value()
			if field.Key() == "_id" {
				if !isNumber(value) && value.Type != bson.TypeNull {
					return false
				}
				continue
			}
			accumulator, ok := value.DocumentOK()
			if !ok {
				return false
			}
			sum, err := accumulator.Elements()
			if err != nil || len(sum) != 1 || sum[0].Key() != "$sum" || !isNumber(sum[0].Value()) {
				return false
			}
		}
		return true
	}
	return false
}

func isNumber(value bson.RawValue) bool {
	switch value.Type {
	case bson.TypeInt32, bson.TypeInt64, bson.TypeDouble, bson.TypeDecimal128:
		return true
	}
	return false
}

func (f *responseFilter) walkDoc(doc bson.D, database, collection string, readings [][]string, applyRules bool) bson.D {
	for i := range doc {
		f.walkField(&doc[i], database, collection, readings, applyRules)
	}
	return doc
}

// walkField decides a field by its original key before the pattern masker can rename it.
func (f *responseFilter) walkField(elem *bson.E, database, collection string, parents [][]string, applyRules bool) {
	visibility := masking.FieldVisible
	var readings [][]string
	if applyRules {
		visibility, readings = f.decide(database, collection, childReadings(parents, elem.Key))
	}
	elem.Value = f.walkValue(elem.Value, database, collection, readings, visibility, applyRules)
	if f.masker != nil {
		// $arrayToObject and $group can name a field after a value.
		elem.Key = f.masker.MaskString(elem.Key)
	}
}

// Array elements share their array's readings, so a rule on a field covers it in every element.
func (f *responseFilter) walkValue(value any, database, collection string, readings [][]string, visibility masking.FieldVisibility, applyRules bool) any {
	if visibility == masking.FieldHidden {
		return nil
	}
	descend := applyRules && visibility == masking.FieldDescend
	if !descend && f.masker == nil {
		return value
	}

	switch v := value.(type) {
	case nil:
		return nil
	case bson.D:
		return f.walkDoc(v, database, collection, readings, descend)
	case bson.A:
		for i, element := range v {
			v[i] = f.walkValue(element, database, collection, readings, visibility, applyRules)
		}
		return v
	}

	// A rule names a subfield, so a scalar here holds nothing listed.
	if descend && f.rules.ShowOnly() {
		return nil
	}
	if f.masker == nil {
		return value
	}
	if s, ok := value.(string); ok {
		return f.masker.MaskString(s)
	}
	if _, ok := value.(bson.Binary); ok {
		return value
	}
	text := fmt.Sprint(value)
	if number, ok := value.(float64); ok {
		// fmt writes a double of a million or more with an exponent, and JavaScript drivers store a long number,
		// such as a card number, as a double.
		text = strconv.FormatFloat(number, 'f', -1, 64)
	}
	if f.masker.MaskString(text) != text {
		// A placeholder would change the field's type.
		return nil
	}
	return value
}

// fieldPath drops the array indexes in a dotted key ("contacts.0.email"), since rules name fields and an
// array's elements share their field's path.
func fieldPath(key string) []string {
	segments := strings.Split(key, ".")
	path := segments[:0]
	for _, segment := range segments {
		if _, err := strconv.Atoi(segment); err == nil {
			continue
		}
		path = append(path, segment)
	}
	return path
}

func commandCollection(command bson.Raw) string {
	elem, err := command.IndexErr(0)
	if err != nil {
		return ""
	}
	collection, _ := elem.Value().StringValueOK()
	return collection
}

func killCursorsCommand(kill *cursorKill, command bson.Raw) ([]byte, error) {
	doc := bson.D{
		{Key: "killCursors", Value: kill.collection},
		{Key: "cursors", Value: bson.A{kill.id}},
		{Key: "$db", Value: kill.database},
	}
	// A cursor opened in a session can only be killed from that session.
	if lsid, err := command.LookupErr("lsid"); err == nil {
		doc = append(doc, bson.E{Key: "lsid", Value: lsid})
	}
	return bson.Marshal(doc)
}
