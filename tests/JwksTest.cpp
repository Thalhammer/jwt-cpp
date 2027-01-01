// Include the generated trait type list for parameterized testing
#include "traits_typelist.h"

template<typename Trait>
class JwksTest : public ::testing::Test {};

TYPED_TEST_SUITE(JwksTest, AllTraitTypes);

TYPED_TEST(JwksTest, OneKeyParse) {
	std::string public_key = R"({
    "alg": "RS256",
    "kty": "RSA",
    "use": "sig",
    "x5c": [
      "MIIC+DCCAeCgAwIBAgIJBIGjYW6hFpn2MA0GCSqGSIb3DQEBBQUAMCMxITAfBgNVBAMTGGN1c3RvbWVyLWRlbW9zLmF1dGgwLmNvbTAeFw0xNjExMjIyMjIyMDVaFw0zMDA4MDEyMjIyMDVaMCMxITAfBgNVBAMTGGN1c3RvbWVyLWRlbW9zLmF1dGgwLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMnjZc5bm/eGIHq09N9HKHahM7Y31P0ul+A2wwP4lSpIwFrWHzxw88/7Dwk9QMc+orGXX95R6av4GF+Es/nG3uK45ooMVMa/hYCh0Mtx3gnSuoTavQEkLzCvSwTqVwzZ+5noukWVqJuMKNwjL77GNcPLY7Xy2/skMCT5bR8UoWaufooQvYq6SyPcRAU4BtdquZRiBT4U5f+4pwNTxSvey7ki50yc1tG49Per/0zA4O6Tlpv8x7Red6m1bCNHt7+Z5nSl3RX/QYyAEUX1a28VcYmR41Osy+o2OUCXYdUAphDaHo4/8rbKTJhlu8jEcc1KoMXAKjgaVZtG/v5ltx6AXY0CAwEAAaMvMC0wDAYDVR0TBAUwAwEB/zAdBgNVHQ4EFgQUQxFG602h1cG+pnyvJoy9pGJJoCswDQYJKoZIhvcNAQEFBQADggEBAGvtCbzGNBUJPLICth3mLsX0Z4z8T8iu4tyoiuAshP/Ry/ZBnFnXmhD8vwgMZ2lTgUWwlrvlgN+fAtYKnwFO2G3BOCFw96Nm8So9sjTda9CCZ3dhoH57F/hVMBB0K6xhklAc0b5ZxUpCIN92v/w+xZoz1XQBHe8ZbRHaP1HpRM4M7DJk2G5cgUCyu3UBvYS41sHvzrxQ3z7vIePRA4WF4bEkfX12gvny0RsPkrbVMXX1Rj9t6V7QXrbPYBAO+43JvDGYawxYVvLhz+BJ45x50GFQmHszfY3BR9TPK8xmMmQwtIvLu1PMttNCs7niCYkSiUv2sc2mlq1i3IashGkkgmo="
    ],
    "n": "yeNlzlub94YgerT030codqEztjfU_S6X4DbDA_iVKkjAWtYfPHDzz_sPCT1Axz6isZdf3lHpq_gYX4Sz-cbe4rjmigxUxr-FgKHQy3HeCdK6hNq9ASQvMK9LBOpXDNn7mei6RZWom4wo3CMvvsY1w8tjtfLb-yQwJPltHxShZq5-ihC9irpLI9xEBTgG12q5lGIFPhTl_7inA1PFK97LuSLnTJzW0bj096v_TMDg7pOWm_zHtF53qbVsI0e3v5nmdKXdFf9BjIARRfVrbxVxiZHjU6zL6jY5QJdh1QCmENoejj_ytspMmGW7yMRxzUqgxcAqOBpVm0b-_mW3HoBdjQ",
    "e": "AQAB",
    "kid": "123456789",
    "x5t": "NjVBRjY5MDlCMUIwNzU4RTA2QzZFMDQ4QzQ2MDAyQjVDNjk1RTM2Qg"
  })";
	EXPECT_ANY_THROW(jwt::parse_jwk<TypeParam>("__not_json__"));
	EXPECT_THROW(jwt::parse_jwk<TypeParam>(R"##(["not","an","object"])##"), std::bad_cast);

	ASSERT_NO_THROW(jwt::parse_jwk<TypeParam>(public_key));
	auto jwk = jwt::parse_jwk<TypeParam>(public_key);

	EXPECT_TRUE(jwk.has_algorithm());
	EXPECT_TRUE(jwk.has_key_id());
	EXPECT_TRUE(jwk.has_x5c());
	EXPECT_FALSE(jwk.has_jwk_claim("foo"));

	EXPECT_EQ("RS256", jwk.get_algorithm());
	EXPECT_EQ("123456789", jwk.get_key_id());
}

// RFC 7517 Sections 4.2-4.7: JWK usage, operations, certificate, thumbprint,
// and curve metadata. The fields remain optional and must round-trip.
TYPED_TEST(JwksTest, RegisteredMetadataParse) {
	std::string jwks_json = R"({
	"keys": [{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"key_ops": ["verify"],
		"alg": "ES256",
		"kid": "ec-signing-key",
		"x5u": "https://issuer.example/cert.pem",
		"x5t": "c2hhLTE=",
		"x5t#S256": "c2hhLTI1Ni0="
	}]
})";

	ASSERT_NO_THROW(jwt::parse_jwks<TypeParam>(jwks_json));
	auto jwks = jwt::parse_jwks<TypeParam>(jwks_json);
	ASSERT_TRUE(jwks.has_jwk("ec-signing-key"));
	auto jwk = jwks.get_jwk("ec-signing-key");

	EXPECT_TRUE(jwk.has_key_type());
	EXPECT_TRUE(jwk.has_curve());
	EXPECT_TRUE(jwk.has_use());
	EXPECT_TRUE(jwk.has_key_operations());
	EXPECT_TRUE(jwk.has_algorithm());
	EXPECT_TRUE(jwk.has_key_id());
	EXPECT_TRUE(jwk.has_x5u());
	EXPECT_TRUE(jwk.has_x5t());
	EXPECT_TRUE(jwk.has_x5t_sha256());

	EXPECT_EQ(jwk.get_key_type(), "EC");
	EXPECT_EQ(jwk.get_curve(), "P-256");
	EXPECT_EQ(jwk.get_use(), "sig");
	EXPECT_EQ(jwk.get_algorithm(), "ES256");
	EXPECT_EQ(jwk.get_key_id(), "ec-signing-key");
	EXPECT_EQ(jwk.get_x5u(), "https://issuer.example/cert.pem");
	EXPECT_EQ(jwk.get_x5t(), "c2hhLTE=");
	EXPECT_EQ(jwk.get_x5t_sha256(), "c2hhLTI1Ni0=");

	auto operations = jwk.get_key_operations();
	EXPECT_EQ(operations.size(), 1);
	EXPECT_EQ(operations.count("verify"), 1);
}

// RFC 7517 Section 4.3: key_ops is an array of operation names.
// RFC 7517 Section 4.4: key values can carry an algorithm restriction.
TYPED_TEST(JwksTest, KeyOperationsMultipleValuesAndAlgorithmRestriction) {
	std::string jwks_json = R"({
	"keys": [{
		"kty": "oct",
		"use": "sig",
		"key_ops": ["sign", "verify"],
		"alg": "HS256",
		"kid": "symmetric-key"
	}]
})";

	auto jwks = jwt::parse_jwks<TypeParam>(jwks_json);
	ASSERT_TRUE(jwks.has_jwk("symmetric-key"));
	auto jwk = jwks.get_jwk("symmetric-key");

	EXPECT_EQ(jwk.get_key_type(), "oct");
	EXPECT_EQ(jwk.get_use(), "sig");
	EXPECT_EQ(jwk.get_algorithm(), "HS256");
	auto operations = jwk.get_key_operations();
	EXPECT_EQ(operations.size(), 2);
	EXPECT_EQ(operations.count("sign"), 1);
	EXPECT_EQ(operations.count("verify"), 1);
}

TYPED_TEST(JwksTest, MultiKeysParse) {
	std::string public_key = R"({
	"keys": [{
			"kid": "internal-gateway-jwt",
			"use": "sig",
			"x5c": ["MIIG1TCCBL2gAwIBAgIIFvMVGp6t\/cMwDQYJKoZIhvcNAQELBQAwZjELMAkGA1UEBhMCR0IxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMTUwMwYDVQQDDCxTdGFuZGFyZCBDaGFydGVyZWQgQmFuayBTaWduaW5nIENBIEcxIC0gU0hBMjAeFw0xODEwMTAxMTI2MzVaFw0yMjEwMTAxMTI2MzVaMIG9MQswCQYDVQQGEwJTRzESMBAGA1UECAwJU2luZ2Fwb3JlMRIwEAYDVQQHDAlTaW5nYXBvcmUxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMRwwGgYDVQQLDBNGb3VuZGF0aW9uIFNlcnZpY2VzMSgwJgYDVQQDDB9pbnRlcm5hbC1nYXRld2F5LWp3dC5hcGkuc2MubmV0MRwwGgYJKoZIhvcNAQkBFg1BUElQU1NAc2MuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArVWBoIi3IJ4nOWXu7\/SDxczqMou1B+c4c2FdQrOXrK31HxAaz4WEtma9BLXFdFHJ5mCCPIvdUcVxxnCynqhMOkZ\/a7acQbUD9cDzI8isMB9JL7VooDw0CctxHxffjqQQVIEhC2Q7zsM1pQayR7cl+pbBlvHIoRxq2n1B0fFvfoiosjf4kDiCpgHdM+v5Hw9aVYmUbroHxmQWqhB0iRTJQPPLZqqQVC50A1Q\/96gkwoODyotc46Uy9wYEpdGrtDG\/thWay3fmMsjpWR0U25xFIrxTrfCGBblYpD7juukWWml2E9rtE2rHgUxbymxXjEw7xrMwcGrhOGyqwoBqJy1JVwIDAQABo4ICLTCCAikwZAYIKwYBBQUHAQEEWDBWMFQGCCsGAQUFBzABhkhodHRwOi8vY29yZW9jc3AuZ2xvYmFsLnN0YW5kYXJkY2hhcnRlcmVkLmNvbS9lamJjYS9wdWJsaWN3ZWIvc3RhdHVzL29jc3AwHQYDVR0OBBYEFIinW4BNDeVEFcuLf8YjZjtySoW9MAwGA1UdEwEB\/wQCMAAwHwYDVR0jBBgwFoAUfNZMoZi33nKrcmVU3TFVQnuEi\/4wggFCBgNVHR8EggE5MIIBNTCCATGggcKggb+GgbxodHRwOi8vY29yZWNybC5nbG9iYWwuc3RhbmRhcmRjaGFydGVyZWQuY29tL2VqYmNhL3B1YmxpY3dlYi93ZWJkaXN0L2NlcnRkaXN0P2NtZD1jcmwmaXNzdWVyPUNOPVN0YW5kYXJkJTIwQ2hhcnRlcmVkJTIwQmFuayUyMFNpZ25pbmclMjBDQSUyMEcxJTIwLSUyMFNIQTIsTz1TdGFuZGFyZCUyMENoYXJ0ZXJlZCUyMEJhbmssQz1HQqJqpGgwZjE1MDMGA1UEAwwsU3RhbmRhcmQgQ2hhcnRlcmVkIEJhbmsgU2lnbmluZyBDQSBHMSAtIFNIQTIxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMQswCQYDVQQGEwJHQjAOBgNVHQ8BAf8EBAMCBsAwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMA0GCSqGSIb3DQEBCwUAA4ICAQBtsoRlDHuOTDChcWdfdVUtRgP0U0ijDSeJi8vULN1rgYnqqJc4PdJno50aiu9MGlxY02O7HW7ZVD6QEG\/pqHmZ0sbWpb\/fumMgZSjP65IcGuS53zgcNtLYnyXyEv+v5T\/CK3bk4Li6tUW3ScJPUwVWwP1E0\/u6aBSb5k\/h4lTwS1o88ybS5pJOg6XutXByp991QQrrs7tp7fKNynjNZbFuG3J1e09X+zTfJOpjaDUofQTkt8IyMRI6Cs4wI1eZA+dAIL8B0n8ze1mRl1FOJqgdZrAQjoqZkCTnc0Il5VY\/dUXxGVg6D9e5pfck3FWT107K9\/5EZoxytpqYXFCjMXi5hx4YjK17OUgm82mZhvqkNdzF8Yq2vFuB3LPfyelESq99xFLykvinrVm1NtZKeDTT1Jq\/VvZt6stO\/tovq1RfJJcznpYcwOzxlnhGR6E+hxuBx7aDJzGf0JaoRxQILH1B2XV9WDI3HPYQsP7XtriX+QUJ\/aly28QkV48RmaGYCsly43YZu1MKudSsw+dhnbZzRsg\/aes3dzGW2x137bQPtux7k2LCSpsTXgedhOys28YoGlsoe8kUv0myAU4Stt+I3mrwO3BKUn+tJggvlDiiiyT1tg2HiklyU\/2FxQkZRMeB0eRrXTpg3l9x2mpF+dDFxOMKszxwD2kgoEZgo6o58A=="],
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		},
		{
			"kid": "internal-0",
			"use": "sig",
			"x5c": ["MIIG1TCCBL2gAwIBAgIIFvMVGp6t\/cMwDQYJKoZIhvcNAQELBQAwZjELMAkGA1UEBhMCR0IxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMTUwMwYDVQQDDCxTdGFuZGFyZCBDaGFydGVyZWQgQmFuayBTaWduaW5nIENBIEcxIC0gU0hBMjAeFw0xODEwMTAxMTI2MzVaFw0yMjEwMTAxMTI2MzVaMIG9MQswCQYDVQQGEwJTRzESMBAGA1UECAwJU2luZ2Fwb3JlMRIwEAYDVQQHDAlTaW5nYXBvcmUxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMRwwGgYDVQQLDBNGb3VuZGF0aW9uIFNlcnZpY2VzMSgwJgYDVQQDDB9pbnRlcm5hbC1nYXRld2F5LWp3dC5hcGkuc2MubmV0MRwwGgYJKoZIhvcNAQkBFg1BUElQU1NAc2MuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArVWBoIi3IJ4nOWXu7\/SDxczqMou1B+c4c2FdQrOXrK31HxAaz4WEtma9BLXFdFHJ5mCCPIvdUcVxxnCynqhMOkZ\/a7acQbUD9cDzI8isMB9JL7VooDw0CctxHxffjqQQVIEhC2Q7zsM1pQayR7cl+pbBlvHIoRxq2n1B0fFvfoiosjf4kDiCpgHdM+v5Hw9aVYmUbroHxmQWqhB0iRTJQPPLZqqQVC50A1Q\/96gkwoODyotc46Uy9wYEpdGrtDG\/thWay3fmMsjpWR0U25xFIrxTrfCGBblYpD7juukWWml2E9rtE2rHgUxbymxXjEw7xrMwcGrhOGyqwoBqJy1JVwIDAQABo4ICLTCCAikwZAYIKwYBBQUHAQEEWDBWMFQGCCsGAQUFBzABhkhodHRwOi8vY29yZW9jc3AuZ2xvYmFsLnN0YW5kYXJkY2hhcnRlcmVkLmNvbS9lamJjYS9wdWJsaWN3ZWIvc3RhdHVzL29jc3AwHQYDVR0OBBYEFIinW4BNDeVEFcuLf8YjZjtySoW9MAwGA1UdEwEB\/wQCMAAwHwYDVR0jBBgwFoAUfNZMoZi33nKrcmVU3TFVQnuEi\/4wggFCBgNVHR8EggE5MIIBNTCCATGggcKggb+GgbxodHRwOi8vY29yZWNybC5nbG9iYWwuc3RhbmRhcmRjaGFydGVyZWQuY29tL2VqYmNhL3B1YmxpY3dlYi93ZWJkaXN0L2NlcnRkaXN0P2NtZD1jcmwmaXNzdWVyPUNOPVN0YW5kYXJkJTIwQ2hhcnRlcmVkJTIwQmFuayUyMFNpZ25pbmclMjBDQSUyMEcxJTIwLSUyMFNIQTIsTz1TdGFuZGFyZCUyMENoYXJ0ZXJlZCUyMEJhbmssQz1HQqJqpGgwZjE1MDMGA1UEAwwsU3RhbmRhcmQgQ2hhcnRlcmVkIEJhbmsgU2lnbmluZyBDQSBHMSAtIFNIQTIxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMQswCQYDVQQGEwJHQjAOBgNVHQ8BAf8EBAMCBsAwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMA0GCSqGSIb3DQEBCwUAA4ICAQBtsoRlDHuOTDChcWdfdVUtRgP0U0ijDSeJi8vULN1rgYnqqJc4PdJno50aiu9MGlxY02O7HW7ZVD6QEG\/pqHmZ0sbWpb\/fumMgZSjP65IcGuS53zgcNtLYnyXyEv+v5T\/CK3bk4Li6tUW3ScJPUwVWwP1E0\/u6aBSb5k\/h4lTwS1o88ybS5pJOg6XutXByp991QQrrs7tp7fKNynjNZbFuG3J1e09X+zTfJOpjaDUofQTkt8IyMRI6Cs4wI1eZA+dAIL8B0n8ze1mRl1FOJqgdZrAQjoqZkCTnc0Il5VY\/dUXxGVg6D9e5pfck3FWT107K9\/5EZoxytpqYXFCjMXi5hx4YjK17OUgm82mZhvqkNdzF8Yq2vFuB3LPfyelESq99xFLykvinrVm1NtZKeDTT1Jq\/VvZt6stO\/tovq1RfJJcznpYcwOzxlnhGR6E+hxuBx7aDJzGf0JaoRxQILH1B2XV9WDI3HPYQsP7XtriX+QUJ\/aly28QkV48RmaGYCsly43YZu1MKudSsw+dhnbZzRsg\/aes3dzGW2x137bQPtux7k2LCSpsTXgedhOys28YoGlsoe8kUv0myAU4Stt+I3mrwO3BKUn+tJggvlDiiiyT1tg2HiklyU\/2FxQkZRMeB0eRrXTpg3l9x2mpF+dDFxOMKszxwD2kgoEZgo6o58A=="],
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		}
	]
})";
	ASSERT_NO_THROW(jwt::parse_jwks<TypeParam>(public_key));
	auto jwks = jwt::parse_jwks<TypeParam>(public_key);
	auto jwk = jwks.get_jwk("internal-gateway-jwt");

	EXPECT_TRUE(jwk.has_algorithm());
	EXPECT_TRUE(jwk.has_key_id());
	EXPECT_TRUE(jwk.has_x5c());
	EXPECT_FALSE(jwk.has_jwk_claim("foo"));

	EXPECT_EQ("RS256", jwk.get_algorithm());
	EXPECT_EQ("internal-gateway-jwt", jwk.get_key_id());

	EXPECT_THROW(jwks.get_jwk("123456"), jwt::error::claim_not_present_exception);
}

TYPED_TEST(JwksTest, Missingx5c) {
	std::string public_key = R"({
	"keys": [{
			"kid": "internal-gateway-jwt",
			"use": "sig",
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		},
		{
			"kid": "internal-0",
			"use": "sig",
			"x5c": [],
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		},
		{
			"kid": "internal-1",
			"x5c": ["1","2","3"],
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		}
	]
})";
	ASSERT_NO_THROW(jwt::parse_jwks<TypeParam>(public_key));
	auto jwks = jwt::parse_jwks<TypeParam>(public_key);
	EXPECT_TRUE(jwks.has_jwk("internal-gateway-jwt"));
	EXPECT_FALSE(jwks.has_jwk("random-jwt"));
	auto jwk = jwks.get_jwk("internal-gateway-jwt");

	EXPECT_TRUE(jwk.has_algorithm());
	EXPECT_THROW(jwk.get_x5c(), jwt::error::claim_not_present_exception);

	auto jwk2 = jwks.get_jwk("internal-0");

	EXPECT_EQ(jwk2.get_x5c().size(), 0);
	EXPECT_THROW(jwk2.get_x5c_key_value(), jwt::error::claim_not_present_exception);

	auto jwk3 = jwks.get_jwk("internal-1");
	EXPECT_EQ(jwk3.get_x5c().size(), 3);
	EXPECT_EQ(jwk3.get_x5c_key_value(), "1");
}

TYPED_TEST(JwksTest, DefaultConstructor) {
	using Jwks = decltype(jwt::parse_jwks<TypeParam>(std::declval<std::string>()));

	Jwks keys{};
	EXPECT_EQ(keys.begin(), keys.end());
	EXPECT_FALSE(keys.has_jwk(""));
	EXPECT_FALSE(keys.has_jwk("random-jwt"));
}

TYPED_TEST(JwksTest, CachingBasedOnKid) {
	std::string public_key = R"({
	"keys": [{
			"kid": "internal-gateway-jwt",
			"use": "sig",
			"x5c": ["MIIG1TCCBL2gAwIBAgIIFvMVGp6t\/cMwDQYJKoZIhvcNAQELBQAwZjELMAkGA1UEBhMCR0IxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMTUwMwYDVQQDDCxTdGFuZGFyZCBDaGFydGVyZWQgQmFuayBTaWduaW5nIENBIEcxIC0gU0hBMjAeFw0xODEwMTAxMTI2MzVaFw0yMjEwMTAxMTI2MzVaMIG9MQswCQYDVQQGEwJTRzESMBAGA1UECAwJU2luZ2Fwb3JlMRIwEAYDVQQHDAlTaW5nYXBvcmUxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMRwwGgYDVQQLDBNGb3VuZGF0aW9uIFNlcnZpY2VzMSgwJgYDVQQDDB9pbnRlcm5hbC1nYXRld2F5LWp3dC5hcGkuc2MubmV0MRwwGgYJKoZIhvcNAQkBFg1BUElQU1NAc2MuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArVWBoIi3IJ4nOWXu7\/SDxczqMou1B+c4c2FdQrOXrK31HxAaz4WEtma9BLXFdFHJ5mCCPIvdUcVxxnCynqhMOkZ\/a7acQbUD9cDzI8isMB9JL7VooDw0CctxHxffjqQQVIEhC2Q7zsM1pQayR7cl+pbBlvHIoRxq2n1B0fFvfoiosjf4kDiCpgHdM+v5Hw9aVYmUbroHxmQWqhB0iRTJQPPLZqqQVC50A1Q\/96gkwoODyotc46Uy9wYEpdGrtDG\/thWay3fmMsjpWR0U25xFIrxTrfCGBblYpD7juukWWml2E9rtE2rHgUxbymxXjEw7xrMwcGrhOGyqwoBqJy1JVwIDAQABo4ICLTCCAikwZAYIKwYBBQUHAQEEWDBWMFQGCCsGAQUFBzABhkhodHRwOi8vY29yZW9jc3AuZ2xvYmFsLnN0YW5kYXJkY2hhcnRlcmVkLmNvbS9lamJjYS9wdWJsaWN3ZWIvc3RhdHVzL29jc3AwHQYDVR0OBBYEFIinW4BNDeVEFcuLf8YjZjtySoW9MAwGA1UdEwEB\/wQCMAAwHwYDVR0jBBgwFoAUfNZMoZi33nKrcmVU3TFVQnuEi\/4wggFCBgNVHR8EggE5MIIBNTCCATGggcKggb+GgbxodHRwOi8vY29yZWNybC5nbG9iYWwuc3RhbmRhcmRjaGFydGVyZWQuY29tL2VqYmNhL3B1YmxpY3dlYi93ZWJkaXN0L2NlcnRkaXN0P2NtZD1jcmwmaXNzdWVyPUNOPVN0YW5kYXJkJTIwQ2hhcnRlcmVkJTIwQmFuayUyMFNpZ25pbmclMjBDQSUyMEcxJTIwLSUyMFNIQTIsTz1TdGFuZGFyZCUyMENoYXJ0ZXJlZCUyMEJhbmssQz1HQqJqpGgwZjE1MDMGA1UEAwwsU3RhbmRhcmQgQ2hhcnRlcmVkIEJhbmsgU2lnbmluZyBDQSBHMSAtIFNIQTIxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMQswCQYDVQQGEwJHQjAOBgNVHQ8BAf8EBAMCBsAwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMA0GCSqGSIb3DQEBCwUAA4ICAQBtsoRlDHuOTDChcWdfdVUtRgP0U0ijDSeJi8vULN1rgYnqqJc4PdJno50aiu9MGlxY02O7HW7ZVD6QEG\/pqHmZ0sbWpb\/fumMgZSjP65IcGuS53zgcNtLYnyXyEv+v5T\/CK3bk4Li6tUW3ScJPUwVWwP1E0\/u6aBSb5k\/h4lTwS1o88ybS5pJOg6XutXByp991QQrrs7tp7fKNynjNZbFuG3J1e09X+zTfJOpjaDUofQTkt8IyMRI6Cs4wI1eZA+dAIL8B0n8ze1mRl1FOJqgdZrAQjoqZkCTnc0Il5VY\/dUXxGVg6D9e5pfck3FWT107K9\/5EZoxytpqYXFCjMXi5hx4YjK17OUgm82mZhvqkNdzF8Yq2vFuB3LPfyelESq99xFLykvinrVm1NtZKeDTT1Jq\/VvZt6stO\/tovq1RfJJcznpYcwOzxlnhGR6E+hxuBx7aDJzGf0JaoRxQILH1B2XV9WDI3HPYQsP7XtriX+QUJ\/aly28QkV48RmaGYCsly43YZu1MKudSsw+dhnbZzRsg\/aes3dzGW2x137bQPtux7k2LCSpsTXgedhOys28YoGlsoe8kUv0myAU4Stt+I3mrwO3BKUn+tJggvlDiiiyT1tg2HiklyU\/2FxQkZRMeB0eRrXTpg3l9x2mpF+dDFxOMKszxwD2kgoEZgo6o58A=="],
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		},
		{
			"kid": "internal-0",
			"use": "sig",
			"x5c": ["MIIG1TCCBL2gAwIBAgIIFvMVGp6t\/cMwDQYJKoZIhvcNAQELBQAwZjELMAkGA1UEBhMCR0IxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMTUwMwYDVQQDDCxTdGFuZGFyZCBDaGFydGVyZWQgQmFuayBTaWduaW5nIENBIEcxIC0gU0hBMjAeFw0xODEwMTAxMTI2MzVaFw0yMjEwMTAxMTI2MzVaMIG9MQswCQYDVQQGEwJTRzESMBAGA1UECAwJU2luZ2Fwb3JlMRIwEAYDVQQHDAlTaW5nYXBvcmUxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMRwwGgYDVQQLDBNGb3VuZGF0aW9uIFNlcnZpY2VzMSgwJgYDVQQDDB9pbnRlcm5hbC1nYXRld2F5LWp3dC5hcGkuc2MubmV0MRwwGgYJKoZIhvcNAQkBFg1BUElQU1NAc2MuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArVWBoIi3IJ4nOWXu7\/SDxczqMou1B+c4c2FdQrOXrK31HxAaz4WEtma9BLXFdFHJ5mCCPIvdUcVxxnCynqhMOkZ\/a7acQbUD9cDzI8isMB9JL7VooDw0CctxHxffjqQQVIEhC2Q7zsM1pQayR7cl+pbBlvHIoRxq2n1B0fFvfoiosjf4kDiCpgHdM+v5Hw9aVYmUbroHxmQWqhB0iRTJQPPLZqqQVC50A1Q\/96gkwoODyotc46Uy9wYEpdGrtDG\/thWay3fmMsjpWR0U25xFIrxTrfCGBblYpD7juukWWml2E9rtE2rHgUxbymxXjEw7xrMwcGrhOGyqwoBqJy1JVwIDAQABo4ICLTCCAikwZAYIKwYBBQUHAQEEWDBWMFQGCCsGAQUFBzABhkhodHRwOi8vY29yZW9jc3AuZ2xvYmFsLnN0YW5kYXJkY2hhcnRlcmVkLmNvbS9lamJjYS9wdWJsaWN3ZWIvc3RhdHVzL29jc3AwHQYDVR0OBBYEFIinW4BNDeVEFcuLf8YjZjtySoW9MAwGA1UdEwEB\/wQCMAAwHwYDVR0jBBgwFoAUfNZMoZi33nKrcmVU3TFVQnuEi\/4wggFCBgNVHR8EggE5MIIBNTCCATGggcKggb+GgbxodHRwOi8vY29yZWNybC5nbG9iYWwuc3RhbmRhcmRjaGFydGVyZWQuY29tL2VqYmNhL3B1YmxpY3dlYi93ZWJkaXN0L2NlcnRkaXN0P2NtZD1jcmwmaXNzdWVyPUNOPVN0YW5kYXJkJTIwQ2hhcnRlcmVkJTIwQmFuayUyMFNpZ25pbmclMjBDQSUyMEcxJTIwLSUyMFNIQTIsTz1TdGFuZGFyZCUyMENoYXJ0ZXJlZCUyMEJhbmssQz1HQqJqpGgwZjE1MDMGA1UEAwwsU3RhbmRhcmQgQ2hhcnRlcmVkIEJhbmsgU2lnbmluZyBDQSBHMSAtIFNIQTIxIDAeBgNVBAoMF1N0YW5kYXJkIENoYXJ0ZXJlZCBCYW5rMQswCQYDVQQGEwJHQjAOBgNVHQ8BAf8EBAMCBsAwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMA0GCSqGSIb3DQEBCwUAA4ICAQBtsoRlDHuOTDChcWdfdVUtRgP0U0ijDSeJi8vULN1rgYnqqJc4PdJno50aiu9MGlxY02O7HW7ZVD6QEG\/pqHmZ0sbWpb\/fumMgZSjP65IcGuS53zgcNtLYnyXyEv+v5T\/CK3bk4Li6tUW3ScJPUwVWwP1E0\/u6aBSb5k\/h4lTwS1o88ybS5pJOg6XutXByp991QQrrs7tp7fKNynjNZbFuG3J1e09X+zTfJOpjaDUofQTkt8IyMRI6Cs4wI1eZA+dAIL8B0n8ze1mRl1FOJqgdZrAQjoqZkCTnc0Il5VY\/dUXxGVg6D9e5pfck3FWT107K9\/5EZoxytpqYXFCjMXi5hx4YjK17OUgm82mZhvqkNdzF8Yq2vFuB3LPfyelESq99xFLykvinrVm1NtZKeDTT1Jq\/VvZt6stO\/tovq1RfJJcznpYcwOzxlnhGR6E+hxuBx7aDJzGf0JaoRxQILH1B2XV9WDI3HPYQsP7XtriX+QUJ\/aly28QkV48RmaGYCsly43YZu1MKudSsw+dhnbZzRsg\/aes3dzGW2x137bQPtux7k2LCSpsTXgedhOys28YoGlsoe8kUv0myAU4Stt+I3mrwO3BKUn+tJggvlDiiiyT1tg2HiklyU\/2FxQkZRMeB0eRrXTpg3l9x2mpF+dDFxOMKszxwD2kgoEZgo6o58A=="],
			"n": "nr9UsxnPVd21iuiGcIJ_Qli2XVlAZe5VbELA1hO2-L4k5gI4fjHZ3ysUcautLpbOYogOQgsnlpsLrCmvNDvBDVzVp2nMbpguJlt12vHSP1fRJJpipGQ8qU-VaXsC4OjOQf3H9ojAU5Vfnl5gZ7kVCd8g4M29l-IRyNpxE-Ccxc2Y7molsCHT6GHLMMBVsd11JIOXMICJf4hz2YYkQ1t7C8SaB2RFRPuGO5Mn6mfAnwdmRera4TBz6_pIPPCgCbN8KOdJItWkr9F7Tjv_0nhh-ZVlQvbQ9PXHyKTj00g3IYUlbZIWHm0Ley__fzNZk2dyAAVjNA2QSzTZJc33MQx1pQ",
			"e": "AQAB",
			"x5t": "-qC0akuyiHT7GcV5a8O5nrFsKVWM9da7lzq6DLrj09I",
			"alg": "RS256",
			"kty": "RSA"
		}
	]
})";
	ASSERT_NO_THROW(jwt::parse_jwks<TypeParam>(public_key));
	auto jwks = jwt::parse_jwks<TypeParam>(public_key);
	std::map<typename TypeParam::string_type, jwt::jwk<TypeParam>> xs;

	for (auto jwk : jwks) {
		xs.emplace(std::make_pair(jwk.get_key_id(), jwk));
	}

	EXPECT_EQ(xs.size(), 2);
}

#if defined(JWT_OPENSSL_3_5)
// RFC 9964 Section 3: the "AKP" key type. Token and key were created by another implementation.
TYPED_TEST(JwksTest, VerifyTokenWithAkpKey) {
	const std::string key = std::string(R"({"kty":"AKP","alg":"ML-DSA-65","kid":"did:web:api.example.com#key-1","pub":")") +
		"SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG-HqiTaIzmiqLVHFlY-LvG606J7mfSwDIJVNVyEsrH"
		"Ip_x1urwOSi9UVEfjYjYR3NsfeJzDVl45UEHExYJeIZ3Eb9VOaC_xMNQwr5XK68O4uL7Fsz-oIAo2ZrEmuu3WTfdzhEc2rYv_zzq"
		"i6IjPR5W-8XFoecm3mP63SrwFrEZF3-j2XGi2Sdxc_zlW2d0WvC3wh1Zfb65Pmoy80HEmlqL6eglCI0fKqRRVdbIrhU2fk6wA7j9"
		"94UQcZSXOfn_8JAj6vRRBNKoSkWQbu1GcaRNwo0nmHu1XfaenoVh9hqApyaZUDhl_tm37nKo4XoZxAgUT0spr-9wMcOm2FcWELQs"
		"n0ISRaiPGX4WgSsDEVm2W5aH5bPpNMUiWumKebpz0rOZ1zUQ7_rRnlO4RQ8LqPzhAS_ZjSYKdKqqE_riSaAGscNPW6C4gvJjeCIv"
		"s28ig8JD8P_rXxu0FKCnDVXj1ApWtsvIiuHwO3sogtmN7qKOFFyd7f2OrxzvLtlKiwUPiWT0bR6g0MKkPg3aYYKtv09u0XW2dCJX"
		"hZvyLzpBfs8fnYkxe15TnVh68WueExPgRRT_pkuos_8rgyH4gRyz-wIsj2ROcKS4Ci-_7mBKu3N5CR6o5sXHTfwCg2ZrQMB5OHAC"
		"ggShNr9dqVaOt5jTSQOL2wwR4DRF54R8tQacdc8orGAcd5nZWCEN28siblGv758d5HsHOHPW0_l0Vr7eCFCC50opiyzUj0swkxVf"
		"NmyPpgHGr4WN-jLAhJGyopiH-QM1lJpdbtqmeYgqOpXWv22XCiIfS509jL84SvgarJXisylOBHiayDcnpdwEVZ-Wr0HYoFNRb-7u"
		"vFJ0brarKBngkQhxDYNfAR-mMGWHKtM01c3_srIxBQfpL8mTrjF9qX9PMJza8PZ-2Z2QIVV2CDhJ-VOyRtf-2z_bZ2eYUKWtQE5k"
		"FH-3z09q7d0Fr7S4NJaNH-iAFJYNzl2UIjZSbhKkeNaeX75pcDELMIwGhFAYz8eyq0MKE6axrHuwLMy7PZEawvEQaGE_vgKb_c4C"
		"z1zTiVDtcsg5RO37x1YVr4f4ZMBR88VUVsVBKGOkDAbR2rVivf8FcbjTw5F7vTAIgLul6Zgjm5X6kbfWQW1POYs6280wmD7TWStN"
		"nvfUI2_QD1DZiqU6I1rEFycg932WFyZymAz-j_elpwJ4PtwroxsiWQFaES_H9GipwvlGQDkALTDvZ4tMt5i8EWIWv3qafBi6A7e1"
		"j9B1FdMRUEnTYUvnoH50QwB1DfHSxYdTOJBZ6vw9eFzN0xwHZIvtwDpcO4rUbQZNWcE9VzdHKfxOKVNi4qUZEgRTBCi8FSKvoo_1"
		"_hZV4wTKW8jCetDgxqOd1N8olWwUs4zJNoLO_kArvV6C0pxGTkTrXTe0j8Vo3-DMbo4WuuoF5RNVkPGSlOc-g2ewIW27gVAwud5V"
		"kT8IA5xCNRxZ5VFd1a-OCJoV5iXo9t7mOThsRkl9eiYyiHdN5YGn3pYptBtEJBQfl4-4MxII797DxuDeObxXBj89zWxHA3PAiJHq"
		"KcvHzG1kg7iIkIOs6GqntRscLP5uKtGNl842-8VupC-ul-anrBFIZEeMNm3x67HnsRqQmFBP1Zdb3x9J3HAAK2PBc5qdJj-61Ac_"
		"ap9sK4r0tMMyoQOgz_pd7rLQYso8IV_TYAJr58UWT0pEJO90lIgE1m9GSHcyyCAseVR4ZHtOpx1ifAhgJMyjVKQfCHezjxmzd0rS"
		"CVyNpTsGniHHauLSAH4WcZ7UAIDTNPfaUun1pZkEOcrwg6lbgz8CrRCgjBptDyYMAHKFvUovR3A6Wu9GUofSU7GKwiUUMWIQ_1Zo"
		"FLEPh6KT1vGZ08OVmZDQwSaLT1DV-fzvu_I3vQwouAGC1mWXQfFPEL-7IbuhKrYgqiOW9WwGhrTqkBeZAiQhay_orXbEqRSO75qG"
		"o2Naaqd7wdz7b7pZp339qbdTDcDKhkjI2XNzjgG6uPCLSQXoSqRkG9YCQQzZdSAmXy8jHys14V6y-gTSvZTVp3q68eDhYQEKmQCH"
		"9bRuqYiyvAUS_aD6kj2t1sRcUwHQlINnMmW1qy4Q9LpSD2u61WSlw9Xie9sID30g4TKWoxgZVMOcZJyUPr4X31wfeq4Kj-EmxHdY"
		"Wl1NZIoNAItq9ejNMb5pqSltTz_SXthvIh5Lk_ZfWSmWdTNiS5I1dQwwcHVQtYU20QmnExxaW75KVxVWfBJTSux2YHYe67n64okc"
		"d0WJuA5WatVX3e9zZxlrcifqmHDvCd3-x51rkxmmh5tSBddr96ulrPM6-1nRf8VOaDg9a-Wgjptm2lPc3gCLspS4WCvRMs3MSZWf"
		"28IeUnIYgMitA1LHnwOkO72ExM39xsUpAF4efNmjSacWijVWm6XeqBiWjVqRRmvW5k4gv2JBcZivxOgcKN137UAoIyOYtS-96GvI"
		"T0dbkBZxDOKqvBGga026yQHsFs82XKPy1TgTlIppOg-T55xGyl1abco9KMpQrRi9E_ylUFndmxhfefnEcZak6BshBLxGCgUeAvLo"
		"RE8"
		R"("})";
	const std::string token =
		"eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOiJkaWQ6d2ViOmFwaS5leGFtcGxlLmNvbSNrZXktMSJ9.eyJpc3N1ZWRBdCI6MTcwMzE"
		"yMzQ1NiwibmV0d29yayI6ImVpcDE1NTo4NDUzIiwicGF5ZXIiOiIweDg1N2IwNjUxOUU5MWUzQTU0NTM4NzkxYkRiYjBFMjIzNzN"
		"lMzZiNjYiLCJyZXNvdXJjZVVybCI6Imh0dHBzOi8vYXBpLmV4YW1wbGUuY29tL3ByZW1pdW0tZGF0YSIsInZlcnNpb24iOjF9.TZ"
		"xtG4fqGPDWXRGszWWfExobi93MRCyyyle2rZmaNgY_MQNjcbOKtSJN-gsc1j_jbmiQWkNlLDheVo4-J4l5Ld-B5e5451QWNyekJK"
		"wB5bdFO5bCSPIizGs3doiAah74FRI5uaIcVxeFwA2zhDbJ0C4E25C-67HjLAwZj38a1KLIyiuUNCnpwj_6_yUiegAk_sezpiXljL"
		"aTGTej4WHvt9n5GopIDCB-AuvZNVbdImw3p6cW51-iDZVLH3faqLavCFJ3Y0BexBWB5Wbmt2ZxLzhuVOMBefm07k7X0bmwb3dW2n"
		"Hj-H6bijy-AhxNUkjBN4R4UIAKYL1Oon3gkRBf7ne_aZFETS3wFEc2EYsT4BA3O05fEc__i8kUXgGqX0V1kcpMOQV0k_ohMVZAbQ"
		"7AeNRIqTBtC9w9dI1eNMW28uiSyMeEGc3T7e7BZ3-o7o-3WYYokRNLdSh3xoNwx0uEvMUlcDguDJ7UFh0ApH_rIiDRtLSjTADHkb"
		"Y7xGNApM9H5BQJIgsfvkrLGyTFSYyNaP8YNdnBhmgZBpRJ7b_K0u38DsEGbOnziUV1ksTj_2BSy-1ONVJqk4mmfWsRj62E33-xHo"
		"Z3icA8bBVBhmZa9PlIq8lftZNGtNqBj8lx_OWknmX29UHZn7aRCnzEzgWx8Fa2tn2-wMDlV05mjXmydLN-RMQgKgcfmEJSIHvpk9"
		"Fwu21ugcKhLkPIVqMwC8ClSe4bhKk2DbYgilVu43_AJ1G-fytK_V-1CbdRRkZKADcX1lkNLnL-gBtYB08fTjdRM8apJU_XH3NA39"
		"DJe63QrCe-RDFbEme7GZYugQVRwEWgG84SH2iHsJQwUeDG1kosLOKW0vr7XhTL3ySOT9zQlMTcg0KjdQqJd71f3LYtZLs9l3JeZn"
		"I2Ifcr0rK8OtwpoFzgyK2ashZBNB2YOVIX2vBkZThV3cpckGrOL3bWNO8bW0FmkgTJC5I4-gvOfSzrR3i8p1LPUXj2ym2nADCZLH"
		"ec8vmqq0ycfWg3qj2AHf9W75hxpPMIDTffkX2I-Oaa-0ukaEswyjI-Yklgeotr4Qn_SOdoVVC4y7U4xMzIvWxaALwBl8WaHFKVK8"
		"z4o1oWVXqPo7CRbcrraNBa7ue3Pkqu80Y9C-Vce5Aw-kBQIzVrwzOn5CE_hSm9MLNwKt-X6itvNwjMjSL4CtZs7z_kQ--4PpqjfW"
		"pL0JkOPla-7B6kUPI2uxmXAHKWN7uvVQUn_RyYUJfqti052-Q2hSe5x9lG4i94PI-eAc_B_ZB8LvseUlynIjxRuz08y47kf82IOW"
		"KyH2f_WNhCYIpzb370q4bQ8bxYW-aStYqi-X4OfmJ6hH5F2inC7JGtiNOKSNpn-Z_EkIWbKXk1j1HInwtEL8BNb6j5PAGiR3butW"
		"M7rQ0dsAWiKx3dIxwnOFy2upabY35ri8S9BPOWg2we-joFqQKYw2JrscmQrCJosnLY8C6CEkSb0Jppl-6K98OX5Ur-wTPUMH-5uL"
		"p5U77zMmR2pDynSBaCjO22Ibtm26PQgo8x4WD8ND2Hhqf6-PEr8C6b6eV1zkWiTsD3gk_kWC9vNuuvRiFRNCaz2-LvsICIuBF-Pn"
		"ETJGX35T1Z0Ar4fB5cweB1LcPfLYgqdpJ2GIx_LhNSf0I1SbwZTxoAgz0uEWgnPjala3asH_H0KkG5W7OZTcenVrIeW4_X0EvHfZ"
		"lswTcrOei6pgWNVyQDg-TT8TzxkRN0AZFIw8BtLK_saeMHh-qFBW-O2ScxYRyqVPy2pVrX1vitoK2gtZQfECczhhIBlGJUC6GcJ0"
		"6b0llLG2ffevvfYQ_bXasxRRBWBv6GVWbUHLYZgGZyYQCCGBsB-LcM3Ax0e4YxE0uqGQR5L9z8jnrjIA5EeC_7-ukqMeFQFzgvxB"
		"M3qsyxlD_PASzeZxKz7GrSbeE3y9oDaqIPHNqpj4BinZ9i0VqNIwkkB3noTP1XA1lTWQW3FxGuKEgjiScxXyVA6fGIU-IEDAtFqT"
		"X64VQlomn_qrJWnKmgLfEtzYKiJGsM7uWG1lpGZxxZ61GYrScNsorCZ9eU3sD-kCx9ZqSurltEKIGcpU6xiwf1KQlKvnuZ7JoZZc"
		"tGN5UoF7cfHRGDEp46SCqt9yTj3AhHwy1-qdRfxfyvKaEh1y7DFDVAmwGd8wsroz0_l7_IXW0UA23xraFhiMjQs7t2-FuVvWUXYn"
		"Ob0rLJyE1CFYg4PrExzcCsOfBO4GQMxMq-sfDs5Aab3AiK6lhy17CbyHrDCfZys8PlkJwZZ-jweIFuo5_4698fGCA7ERFTYJpode"
		"iNHTIBY_ZHAbYGq_jzT3QriRVGzgzfp6wPtzbAWry4Ymk7AndsBVpOw0yFrZpWccIa7y8xFaCb9tD-tP5PoOiaSanvWJEHxqbaQ_"
		"DtHYNErATGa8q3_vgj2m3CPr5ZD2F3g2t71zlF5qNeW57q0joEOBSBOl0pnJAAXXD3SzH2sbL5d4VpgZh1pdUYGyNkkccnDPhEfs"
		"EkPyosbGjusdbfg3JSIshDEHQDUe-awS0-MtFaf-ywPrf6_1-0F2MCYHpSjhvy6qeRNxk3UkVNnJSNzJLVbQMR-uQgZMp5NqLwdM"
		"uvjPHp04viqNPqbMFDH4_MNrFEY0b3xEitdbO0mFI5S-NRR8xjLtjywM98NBkJsT3qKeQ0FAEV6N0vI3snye0RlH1WQvnGmn47St"
		"ILxyvB0mMqOTrfU7ZKOwFCeZpyoXK6jiEm0UvEE9eKXaB-8fMlRs0fr7Igx91pMdFkaNlq5cfk6mysM4Njfm1cP3l82ypKsvoLOz"
		"GfePrURHVG01MeWWMC1Ftcg9E-iZ55ztzUNiQ9fHdXphZnNv04hNo1oMs8OlmypIz9J69ghl8xv5NYkGVIJw8yynXhuqgPKuI6Dy"
		"xLySw1M5t3ix0ivC7-DE2rUim0NNI-iHgW8lsauTdfPqVZiO-DNm9lefcvHOg3NOKrzMb0Uv1ueFVHSoj5Jb7xekSAa8IoHpGk9V"
		"W6i8oVTWDMLZ68mloKNctHGJfPIhw5fNPakldsnVXKW6tk3UDxxuL8GNSfjAbL-qgA7ky_82J4DHF6jzE96j9K3rvu8hAhy2MxCc"
		"xd6-Pv_3fc0oOmRhpghcms5Osgo7_IdrBGRroh5QPY7HUqJbn7YGtrVO1EZ8ws7Wn4SoTr7JkB5Qg5IT3WboW4f9x1LGfcpDQ7S0"
		"YSE3UbqcM3IjdMwWCk_57PfrbbKyreqVbVOAJmmICVznXq3w7mMDXcOhdgqfZ0mApnJmkr9TH-73LRwz31t8PRkV8PP6D7iTmdmp"
		"ovMdGhFQhKtg_OFmx4MYtAxN313ifZRwQTbcoY-bVKQXvg7LEWCcH13nMpePG6Ck0MDEIUjYrF2ssXBOg02uZKLS2nNQzkcY6RmS"
		"K-rsTTXilcHHnPsw2BaYLP14w6LobBGOzYgckeibi5O86htJdGwUeNhhvE_rQ-K9ihScBMEMFppaXiX-5l29aWdDxuSbMNRz_ual"
		"2opley99crunOp_EsHKBfpU2HIVWUk3m9czkRnS1yoNWzG7mwFxWf3hs_o07cwMCQx2QowuXt-4Xq7gqt7mymQ8GmTrHygQy8-y7"
		"tmEQIxEGvypghmMnweQuqQVmo3Sg80lnH8EMq6SgGm3zZDCSiJLK7iBgzZlfwH04bpESNYv-ERsQLtkGaMUNrNMG3vWncItpDHZK"
		"_ZoItdI1k0UDKEyHuKiWAfxtYAm0T4ZEB_tv4f352b6yWIFn7GTIh8Zqb1J4Y57L3ltrETFqCq1xsXBTtPaCtqkhXTsaUV4ESaKz"
		"lgwqdbiuR_PUkMLWXnVKU-RiOmDONNJPjnIiED0jVEEGHYjNAMZRJ4G3vqDFtr8vf7T52RUvEzlqsZjL043D2mVkXHLs38cag8Ek"
		"wrmXYTiuax3ktVXfDoTCkGN7sKvqKVt6xXgi2nsZf2TdgcFH3B-7WdPKriAR_GZaI3BfSJRMx824qH7PFwuDQiFnmQGOGP-D2r8Y"
		"HerlNI8BFqwEA8YFvpzwY8itjCScqGMnBkxQsXrOR8wKKCVGNPndEjxM8k6K7XwdYgxllWJbuIvZhTRaOYzI-bKY1HwKiBG-qUYP"
		"3VCsB8NmiEzx3Ihq8ixiKwvVv3VsIQxN9YmSWm4Wta_8u0AEgc-25O8pqY8WJC-3FQowvjD8znDpSHSLFnDYzbdWGJONxbuESIKc"
		"juFsQYFgDtHF5NsCUMukBIU3o-7-NJcV4wjFsLHQtOpfYjJVQL3qA29jlIks-hxZTDk6UYOTPuPh0nd646ZPpS-ptrZ2sp_aIcyr"
		"0MKRjA-bukZ2C4BmRKP9KAUSEVSCwbj5MJU2CcN6kiNK7N7iA8XsvQ0-gLFlR5fobc-gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		"AAAwcJDhUd";

	const auto jwk = jwt::parse_jwk<TypeParam>(key);
	EXPECT_EQ("AKP", jwk.get_key_type());
	const auto pub = jwk.get_jwk_claim("pub").as_string();
	const auto pem = jwt::helper::create_public_key_from_akp_components(jwk.get_algorithm(), pub);

	auto verify = jwt::verify<TypeParam>().allow_algorithm(jwt::algorithm::mldsa65(pem));
	EXPECT_NO_THROW(verify.verify(jwt::decode<TypeParam>(token)));

	// Right key, wrong parameter set; key too short; unknown algorithm
	EXPECT_THROW(jwt::helper::create_public_key_from_akp_components("ML-DSA-44", pub), jwt::error::ecdsa_exception);
	EXPECT_THROW(jwt::helper::create_public_key_from_akp_components("ML-DSA-65", pub.substr(4)),
				 jwt::error::ecdsa_exception);
	EXPECT_THROW(jwt::helper::create_public_key_from_akp_components("ES256", pub), jwt::error::ecdsa_exception);
}
#endif
