package service

import "testing"

func TestAggregatorState(t *testing.T) {
 timer:=map[string]string{"LoadState":"loaded","ActiveState":"active"}
 unit:=map[string]string{"LoadState":"loaded","ActiveState":"inactive","Result":"success"}
 if got:=AggregatorState(timer,unit);got!="Pending"{t.Fatal(got)}
 unit["ExecMainExitTimestamp"]="Thu 2026-12-10 01:00:00 UTC"
 if got:=AggregatorState(timer,unit);got!="Healthy"{t.Fatal(got)}
 unit["Result"]="exit-code"
 if got:=AggregatorState(timer,unit);got!="Failed"{t.Fatal(got)}
 if got:=AggregatorState(nil,unit);got!="Unavailable"{t.Fatal(got)}
}
