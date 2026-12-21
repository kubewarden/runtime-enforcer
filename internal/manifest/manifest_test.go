package manifest_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kubewarden/runtime-enforcer/internal/manifest"
)

const stream = `apiVersion: v1
kind: ConfigMap
metadata: {name: one}
---
---
apiVersion: v1
kind: List
metadata: {resourceVersion: ""}
items:
- {apiVersion: v1, kind: ConfigMap, metadata: {name: two}}
- {apiVersion: v1, kind: ConfigMap, metadata: {name: three}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: four}
`

func TestForEachDocument(t *testing.T) {
	t.Parallel()

	var kinds, names []string
	err := manifest.ForEachDocument(strings.NewReader(stream), func(doc *unstructured.Unstructured) error {
		kinds = append(kinds, doc.GetKind())
		names = append(names, doc.GetName())
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"ConfigMap", "List", "ConfigMap"}, kinds, "a List is one document")
	assert.Equal(t, []string{"one", "", "four"}, names)
}

func TestForEachObject(t *testing.T) {
	t.Parallel()

	var names []string
	err := manifest.ForEachObject(strings.NewReader(stream), func(obj *unstructured.Unstructured) error {
		names = append(names, obj.GetName())
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"one", "two", "three", "four"}, names, "the items of a List are passed one by one")
}

// TestListItemsShareFields checks that a change of an item is a change of
// the list, so that a caller can fix the items and write the List back.
func TestListItemsShareFields(t *testing.T) {
	t.Parallel()

	var list *unstructured.Unstructured
	err := manifest.ForEachDocument(strings.NewReader(stream), func(doc *unstructured.Unstructured) error {
		if doc.IsList() {
			list = doc
		}
		return nil
	})
	require.NoError(t, err)
	require.NotNil(t, list)

	items, err := manifest.ListItems(list)
	require.NoError(t, err)
	require.Len(t, items, 2)
	items[1].SetName("changed")

	again, err := manifest.ListItems(list)
	require.NoError(t, err)
	assert.Equal(t, "changed", again[1].GetName())
}

func TestErrors(t *testing.T) {
	t.Parallel()

	failure := errors.New("stop")
	tests := []struct {
		name string
		fn   func() error
		err  string
	}{
		{
			name: "invalid document",
			fn: func() error {
				return manifest.ForEachDocument(strings.NewReader("a: b\n---\n[not, a, map]\n"),
					func(*unstructured.Unstructured) error { return nil })
			},
			err: "document 2:",
		},
		{
			name: "error of the document function",
			fn: func() error {
				return manifest.ForEachDocument(strings.NewReader(stream),
					func(*unstructured.Unstructured) error { return failure })
			},
			err: "document 1: stop",
		},
		{
			name: "error of the object function",
			fn: func() error {
				return manifest.ForEachObject(strings.NewReader(stream),
					func(obj *unstructured.Unstructured) error {
						if obj.GetName() == "three" {
							return failure
						}
						return nil
					})
			},
			err: "document 2: stop",
		},
		{
			name: "invalid list item",
			fn: func() error {
				return manifest.ForEachObject(strings.NewReader("kind: List\nitems: [1]\n"),
					func(*unstructured.Unstructured) error { return nil })
			},
			err: "document 1:",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.ErrorContains(t, tt.fn(), tt.err)
		})
	}
}
