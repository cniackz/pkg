package condition

import "testing"

func TestMiniCD(t *testing.T) {
	key := S3XAmzServerSideEncryptionAwsKmsKeyID.ToKey()
	ev := func(f Function, req string) bool {
		return f.evaluate(map[string][]string{key.Name(): {req}})
	}
	mk := func(nf func(string, Key, ...string) (Function, error), v string) Function {
		f, err := nf("", key, v)
		if err != nil { t.Fatal(err) }
		return f
	}
	// (c) IgnoreCase: policy value may write the prefix in any case.
	t.Logf("(c) IgnoreCase cond ARN:AWS:KMS:mykey vs req mykey            = %v (esperado true)", ev(mk(NewStringEqualsIgnoreCaseFunc, "ARN:AWS:KMS:mykey"), "mykey"))
	t.Logf("(c) IgnoreCase cond ARN:AWS:KMS:mykey vs req arn:aws:kms:mykey = %v (esperado true)", ev(mk(NewStringEqualsIgnoreCaseFunc, "ARN:AWS:KMS:mykey"), "arn:aws:kms:mykey"))
	t.Logf("(c) control StringEquals cond ARN:AWS:KMS:mykey vs req mykey   = %v (esperado false, prefijo case-sensitive)", ev(mk(NewStringEqualsFunc, "ARN:AWS:KMS:mykey"), "mykey"))
	t.Logf("(c) IgnoreCase cond mykey vs req ARN:AWS:KMS:mykey            = %v (esperado false, req con prefijo mayus no se despoja)", ev(mk(NewStringEqualsIgnoreCaseFunc, "mykey"), "ARN:AWS:KMS:mykey"))
	// (d) StringLike arn:* se evalua contra el key name.
	t.Logf("(d) StringLike cond arn:* vs req arn:aws:kms:mykey            = %v (esperado false)", ev(mk(NewStringLikeFunc, "arn:*"), "arn:aws:kms:mykey"))
	t.Logf("(d) StringLike cond arn:* vs req mykey                        = %v (esperado false)", ev(mk(NewStringLikeFunc, "arn:*"), "mykey"))
	t.Logf("(d) StringLike cond my* vs req arn:aws:kms:mykey (control)    = %v (esperado true)", ev(mk(NewStringLikeFunc, "my*"), "arn:aws:kms:mykey"))
}
