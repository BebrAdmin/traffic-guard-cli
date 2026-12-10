package service

import "testing"

func TestRemainingUsesDifference(t *testing.T){
 if got:=formatRemaining(1812000000,1800000000);got!="in 12s"{t.Fatal(got)}
 if got:=formatRemaining(1500000,2000000);got!="Due"{t.Fatal(got)}
 if got:=formatRemaining(^uint64(0),100);got!="Unavailable"{t.Fatal(got)}
}
