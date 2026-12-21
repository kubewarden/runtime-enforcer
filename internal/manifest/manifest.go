// Package manifest reads streams of Kubernetes objects in YAML or JSON.
package manifest

import (
	"errors"
	"fmt"
	"io"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
)

const decoderBufferSize = 4096

// ForEachDocument calls fn for each document of a stream of YAML or JSON
// documents, in order. Empty documents are ignored. A List is passed as one
// document: use ListItems to read its items. The errors of fn are returned
// with the number of the document.
func ForEachDocument(r io.Reader, fn func(doc *unstructured.Unstructured) error) error {
	decoder := yaml.NewYAMLOrJSONDecoder(r, decoderBufferSize)
	for doc := 1; ; doc++ {
		obj := &unstructured.Unstructured{}
		err := decoder.Decode(&obj.Object)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("document %d: %w", doc, err)
		}
		if len(obj.Object) == 0 {
			continue
		}
		if err = fn(obj); err != nil {
			return fmt.Errorf("document %d: %w", doc, err)
		}
	}
}

// ForEachObject calls fn for each object of a stream of YAML or JSON
// documents, in order. Empty documents are ignored, and the items of a List
// are passed one by one. The errors of fn are returned with the number of
// the document.
func ForEachObject(r io.Reader, fn func(obj *unstructured.Unstructured) error) error {
	return ForEachDocument(r, func(doc *unstructured.Unstructured) error {
		objects := []*unstructured.Unstructured{doc}
		if doc.IsList() {
			var err error
			if objects, err = ListItems(doc); err != nil {
				return err
			}
		}
		for _, o := range objects {
			if err := fn(o); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListItems returns the items of a List. An item shares its fields with the
// list, so a change of a field of an item also changes the list.
func ListItems(list *unstructured.Unstructured) ([]*unstructured.Unstructured, error) {
	var items []*unstructured.Unstructured
	err := list.EachListItem(func(o runtime.Object) error {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return fmt.Errorf("unexpected list item type %T", o)
		}
		items = append(items, u)
		return nil
	})
	return items, err
}
