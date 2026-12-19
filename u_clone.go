package tls

import (
	"reflect"
	"unsafe"
)

// clone returns a deep copy of the ClientHelloSpec and its extension state.
// Function values are reused as-is.
func (chs *ClientHelloSpec) clone() *ClientHelloSpec {
	if chs == nil {
		return nil
	}

	cloned := deepCloneValue(reflect.ValueOf(chs), make(map[deepCloneVisit]reflect.Value, len(chs.Extensions)+3))
	return cloned.Interface().(*ClientHelloSpec)
}

type deepCloneVisit struct {
	ptr              uintptr
	typ              reflect.Type
	length, capacity int
}

func deepCloneValue(v reflect.Value, seen map[deepCloneVisit]reflect.Value) reflect.Value {
	if !v.IsValid() {
		return v
	}
	v = addressableValue(v)

	if cloned, ok := seenValue(v, seen); ok {
		return cloned
	}

	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}

		cloned := reflect.New(v.Type().Elem())
		recordClone(v, cloned, seen)
		if v.Elem().Kind() == reflect.Struct {
			deepCloneStruct(cloned.Elem(), v.Elem(), seen)
		} else {
			cloned.Elem().Set(deepCloneValue(v.Elem(), seen))
		}
		return cloned
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}

		// The dynamic value is directly assignable to the destination interface.
		return deepCloneValue(v.Elem(), seen)
	case reflect.Struct:
		cloned := reflect.New(v.Type()).Elem()
		if !v.CanAddr() {
			// A struct stored by value in an interface or map has no
			// address. Stage it in the destination so private fields are
			// addressable before cloning any references they contain.
			cloned.Set(v)
			v = cloned
		}
		deepCloneStruct(cloned, v, seen)
		return cloned
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}

		cloned := reflect.MakeSlice(v.Type(), v.Len(), v.Cap())
		recordClone(v, cloned, seen)
		// Repeated views must point to the same clone. Once recorded,
		// scalar slices can be copied without visiting each element.
		switch v.Type().Elem().Kind() {
		case reflect.Uint8, reflect.Uint16, reflect.String:
			// An unexported field of a value extension can be read-only.
			// Its elements are addressable even when reflect.Copy rejects it.
			if v.CanInterface() {
				reflect.Copy(cloned, v)
				return cloned
			}
		}
		for i := 0; i < v.Len(); i++ {
			cloned.Index(i).Set(deepCloneValue(v.Index(i), seen))
		}
		return cloned
	case reflect.Array:
		cloned := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			addressableValue(cloned.Index(i)).Set(deepCloneValue(v.Index(i), seen))
		}
		return cloned
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}

		cloned := reflect.MakeMapWithSize(v.Type(), v.Len())
		recordClone(v, cloned, seen)
		iter := v.MapRange()
		for iter.Next() {
			cloned.SetMapIndex(deepCloneValue(iter.Key(), seen), deepCloneValue(iter.Value(), seen))
		}
		return cloned
	default:
		return v
	}
}

func deepCloneStruct(dst, src reflect.Value, seen map[deepCloneVisit]reflect.Value) {
	for i := 0; i < src.NumField(); i++ {
		addressableValue(dst.Field(i)).Set(deepCloneValue(src.Field(i), seen))
	}
}

func seenValue(v reflect.Value, seen map[deepCloneVisit]reflect.Value) (reflect.Value, bool) {
	visit, ok := deepCloneVisitFor(v)
	if !ok {
		return reflect.Value{}, false
	}

	cloned, ok := seen[visit]
	return cloned, ok
}

func recordClone(v reflect.Value, cloned reflect.Value, seen map[deepCloneVisit]reflect.Value) {
	visit, ok := deepCloneVisitFor(v)
	if !ok {
		return
	}
	seen[visit] = cloned
}

func deepCloneVisitFor(v reflect.Value) (deepCloneVisit, bool) {
	if !v.IsValid() {
		return deepCloneVisit{}, false
	}

	switch v.Kind() {
	case reflect.Pointer, reflect.Map:
		if v.IsNil() {
			return deepCloneVisit{}, false
		}
		return deepCloneVisit{ptr: v.Pointer(), typ: v.Type()}, true
	case reflect.Slice:
		if v.IsNil() || v.Pointer() == 0 {
			return deepCloneVisit{}, false
		}
		// Different views can begin at the same address.
		return deepCloneVisit{ptr: v.Pointer(), typ: v.Type(), length: v.Len(), capacity: v.Cap()}, true
	default:
		return deepCloneVisit{}, false
	}
}

func addressableValue(v reflect.Value) reflect.Value {
	if !v.IsValid() || v.CanSet() || !v.CanAddr() {
		return v
	}
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
}
