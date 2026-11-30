package dis

import (
	"sort"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/hyperledger/fabric-chaincode-go/shim"
)

const resourceSourceKind = "ResourceSource"

func persistResourceSourceIndex(stub shim.ChaincodeStubInterface, doi string, before, next *domain.Resource) error {
	previous := domain.ResourceSourceKeys(before)
	current := domain.ResourceSourceKeys(next)
	var removed, added []string
	for k := range previous {
		if _, kept := current[k]; !kept {
			removed = append(removed, k.IndexKey())
		}
	}
	for k := range current {
		if _, existed := previous[k]; !existed {
			added = append(added, k.IndexKey())
		}
	}
	sort.Strings(removed)
	sort.Strings(added)
	for _, k := range removed {
		if err := remove(stub, resourceSourceKind, k, doi); err != nil {
			return err
		}
	}
	for _, k := range added {
		if err := put(stub, resourceSourceKind, true, k, doi); err != nil {
			return err
		}
	}
	return nil
}

func sourceObjects(stub shim.ChaincodeStubInterface, k domain.SourceKey) ([]domain.DataIdentifier, error) {
	it, err := stub.GetStateByPartialCompositeKey(resourceSourceKind, []string{k.IndexKey()})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var candidates []domain.DataIdentifier
	for it.HasNext() {
		entry, err := it.Next()
		if err != nil {
			return nil, err
		}
		_, attrs, err := stub.SplitCompositeKey(entry.Key)
		if err != nil {
			return nil, err
		}
		if len(attrs) != 2 {
			continue
		}
		d, found, err := object(stub, attrs[1])
		if err != nil {
			return nil, err
		}
		if found {
			candidates = append(candidates, d.Data)
		}
	}
	return candidates, nil
}
