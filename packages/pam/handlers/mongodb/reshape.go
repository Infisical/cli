package mongodb

import (
	"bytes"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// reshaping says whether a command's results can hold values under names they didn't come from, which field
// rules can't trace.
type reshaping int

const (
	notReshaped reshaping = iota
	reshaped
	// reshapedKeys means field names can also be built from values, as $arrayToObject does.
	reshapedKeys
)

// Stages that only filter, order or unwind documents, leaving every value under its own path.
var pathPreservingStages = map[string]bool{
	"$match": true, "$sort": true, "$limit": true, "$skip": true, "$sample": true, "$unwind": true, "$unset": true,
}

var keyBuildingOperators = [][]byte{[]byte("$arrayToObject"), []byte("$setField"), []byte("$replaceRoot"), []byte("$replaceWith")}

func commandReshaping(cmd string, command bson.Raw) reshaping {
	var changed bool
	switch cmd {
	case "aggregate":
		// An aggregate with no collection, such as one starting with $documents, makes up its documents.
		if _, ok := command.Lookup("aggregate").StringValueOK(); !ok {
			changed = true
		}
		stages, _ := command.Lookup("pipeline").ArrayOK()
		values, _ := stages.Values()
		for _, value := range values {
			stage, ok := value.DocumentOK()
			if !ok {
				return reshapedKeys
			}
			elem, err := stage.IndexErr(0)
			if err != nil {
				continue
			}
			name := elem.Key()
			switch {
			case pathPreservingStages[name]:
			case name == "$project" && plainProjection(elem.Value()):
			default:
				changed = true
			}
		}
	case "find":
		changed = !plainProjection(command.Lookup("projection"))
	case "findandmodify":
		changed = !plainProjection(command.Lookup("fields"))
	}
	if !changed {
		return notReshaped
	}
	for _, operator := range keyBuildingOperators {
		if bytes.Contains(command, operator) {
			return reshapedKeys
		}
	}
	return reshaped
}

// plainProjection reports whether a projection only includes or excludes fields, or slices or matches
// within an array, rather than computing a value under a field's name.
func plainProjection(value bson.RawValue) bool {
	if value.Type == 0 || value.Type == bson.TypeNull {
		return true
	}
	doc, ok := value.DocumentOK()
	if !ok {
		return false
	}
	elems, err := doc.Elements()
	if err != nil {
		return false
	}
	for _, elem := range elems {
		v := elem.Value()
		switch v.Type {
		case bson.TypeInt32, bson.TypeInt64, bson.TypeDouble, bson.TypeBoolean:
		case bson.TypeEmbeddedDocument:
			inner, _ := v.Document().Elements()
			if len(inner) != 1 {
				return false
			}
			if key := inner[0].Key(); key != "$slice" && key != "$elemMatch" {
				return false
			}
		default:
			return false
		}
		if strings.HasPrefix(elem.Key(), "$") {
			return false
		}
	}
	return true
}

// hideReshaped masks a whole document for show-only rules, keeping its field names unless values could
// have built them.
func hideReshaped(doc any, level reshaping) any {
	d, ok := doc.(bson.D)
	if !ok {
		return nil
	}
	out := make(bson.D, len(d))
	for i, elem := range d {
		key := elem.Key
		if level == reshapedKeys && key != "_id" {
			key = maskedKey(i)
		}
		out[i] = bson.E{Key: key, Value: nil}
	}
	return out
}

func maskedKey(i int) string {
	if i == 0 {
		return "[MASKED]"
	}
	return "[MASKED]" + strings.Repeat("_", i)
}
