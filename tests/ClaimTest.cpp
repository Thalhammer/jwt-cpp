// Include the generated trait type list for parameterized testing
#include "traits_typelist.h"

#include <gmock/gmock.h>
using ::testing::AnyOf;

template<typename Trait>
class ClaimTest : public ::testing::Test {};

TYPED_TEST_SUITE(ClaimTest, AllTraitTypes);

TYPED_TEST(ClaimTest, AudienceAsString) {
	std::string const token =
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJ0ZXN0In0.WZnM3SIiSRHsbO3O7Z2bmIzTJ4EC32HRBKfLznHhrh4";
	auto decoded = jwt::decode<TypeParam>(token);

	EXPECT_TRUE(decoded.has_algorithm());
	EXPECT_TRUE(decoded.has_type());
	EXPECT_FALSE(decoded.has_content_type());
	EXPECT_FALSE(decoded.has_key_id());
	EXPECT_FALSE(decoded.has_issuer());
	EXPECT_FALSE(decoded.has_subject());
	EXPECT_TRUE(decoded.has_audience());
	EXPECT_FALSE(decoded.has_expires_at());
	EXPECT_FALSE(decoded.has_not_before());
	EXPECT_FALSE(decoded.has_issued_at());
	EXPECT_FALSE(decoded.has_id());

	EXPECT_EQ("HS256", decoded.get_algorithm());
	EXPECT_EQ("JWT", decoded.get_type());
	auto aud = decoded.get_audience();
	EXPECT_EQ(1, aud.size());
	EXPECT_EQ("test", *aud.begin());
}

TYPED_TEST(ClaimTest, SetAudienceAsString) {
	auto token = jwt::create<TypeParam>().set_type("JWT").set_audience("test").sign(jwt::algorithm::hs256("test"));
	// Header claim order does not matter, so check both possibilities
	EXPECT_THAT(
		token,
		AnyOf("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJ0ZXN0In0.ny5Fa0vzAg7tNL95KWg_ecBNd3XP3tdAzq0SFA6diY4",
			  "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJ0ZXN0In0.3PVcrRz3ipFzs8vJaIlRNViUae48dIXWv5FLX5PJDzA"));
}

TYPED_TEST(ClaimTest, AudienceAsSet) {
	std::string const token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhdWQiOlsidGVzdCIsInRlc3QyIl19.";
	auto decoded = jwt::decode<TypeParam>(token);

	EXPECT_TRUE(decoded.has_algorithm());
	EXPECT_TRUE(decoded.has_type());
	EXPECT_FALSE(decoded.has_content_type());
	EXPECT_FALSE(decoded.has_key_id());
	EXPECT_FALSE(decoded.has_issuer());
	EXPECT_FALSE(decoded.has_subject());
	EXPECT_TRUE(decoded.has_audience());
	EXPECT_FALSE(decoded.has_expires_at());
	EXPECT_FALSE(decoded.has_not_before());
	EXPECT_FALSE(decoded.has_issued_at());
	EXPECT_FALSE(decoded.has_id());

	EXPECT_EQ("none", decoded.get_algorithm());
	EXPECT_EQ("JWT", decoded.get_type());
	auto aud = decoded.get_audience();
	EXPECT_EQ(2, aud.size());
	EXPECT_TRUE(aud.count("test") > 0);
	EXPECT_TRUE(aud.count("test2") > 0);
}

TYPED_TEST(ClaimTest, SetAudienceAsSet) {
	auto token = jwt::create<TypeParam>()
					 .set_type("JWT")
					 .set_audience(typename TypeParam::array_type{typename TypeParam::value_type("test"),
																  typename TypeParam::value_type("test2")})
					 .sign(jwt::algorithm::none{});

	// Header claim order does not matter, so check both possibilities
	EXPECT_THAT(token, AnyOf("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhdWQiOlsidGVzdCIsInRlc3QyIl19.",
							 "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJhdWQiOlsidGVzdCIsInRlc3QyIl19."));
}

// RFC 7519 Section 4.1: registered JWT claims.
// RFC 7515 Section 4.1.10: registered JWS protected header member "kid".
// RFC 7515 Section 4.1.12: "cty" (and Section 5.2 for "typ") for nested/processable payload metadata.
TYPED_TEST(ClaimTest, RegisteredClaimsAndHeadersRoundTrip) {
	const auto timestamp = std::chrono::system_clock::from_time_t(100);
	auto token = jwt::create<TypeParam>()
					 .set_issuer("issuer.example")
					 .set_subject("subject-123")
					 .set_audience(typename TypeParam::array_type{typename TypeParam::value_type("api-one"),
																  typename TypeParam::value_type("api-two")})
					 .set_expires_at(timestamp)
					 .set_not_before(timestamp)
					 .set_issued_at(timestamp)
					 .set_id("jti-123")
					 .set_key_id("key-123")
					 .set_content_type("application/json")
					 .set_type("JWT")
					 .sign(jwt::algorithm::none{});

	auto decoded = jwt::decode<TypeParam>(token);

	EXPECT_TRUE(decoded.has_issuer());
	EXPECT_TRUE(decoded.has_subject());
	EXPECT_TRUE(decoded.has_audience());
	EXPECT_TRUE(decoded.has_expires_at());
	EXPECT_TRUE(decoded.has_not_before());
	EXPECT_TRUE(decoded.has_issued_at());
	EXPECT_TRUE(decoded.has_id());
	EXPECT_TRUE(decoded.has_key_id());
	EXPECT_TRUE(decoded.has_content_type());

	EXPECT_EQ(decoded.get_issuer(), "issuer.example");
	EXPECT_EQ(decoded.get_subject(), "subject-123");
	auto audience = decoded.get_audience();
	EXPECT_EQ(audience.size(), 2);
	EXPECT_EQ(audience.count("api-one"), 1);
	EXPECT_EQ(audience.count("api-two"), 1);
	EXPECT_EQ(decoded.get_expires_at(), timestamp);
	EXPECT_EQ(decoded.get_not_before(), timestamp);
	EXPECT_EQ(decoded.get_issued_at(), timestamp);
	EXPECT_EQ(decoded.get_id(), "jti-123");
	EXPECT_EQ(decoded.get_key_id(), "key-123");
	EXPECT_EQ(decoded.get_content_type(), "application/json");
	EXPECT_EQ(decoded.get_type(), "JWT");
}

// RFC 7519 Section 4.1: iss, sub, aud, exp, nbf, iat, and jti
// require the claim types specified by their respective subsections.
TYPED_TEST(ClaimTest, RegisteredClaimsRejectWrongTypes) {
	auto token = jwt::create<TypeParam>()
					 .set_payload_claim("iss", typename TypeParam::value_type(static_cast<int64_t>(123)))
					 .set_payload_claim("sub", typename TypeParam::value_type(static_cast<int64_t>(123)))
					 .set_payload_claim("aud", typename TypeParam::value_type(static_cast<int64_t>(123)))
					 .set_payload_claim("exp", typename TypeParam::value_type("tomorrow"))
					 .set_payload_claim("nbf", typename TypeParam::value_type(true))
					 .set_payload_claim("iat", typename TypeParam::value_type("yesterday"))
					 .set_payload_claim("jti", typename TypeParam::value_type(static_cast<int64_t>(123)))
					 .sign(jwt::algorithm::none{});

	auto decoded = jwt::decode<TypeParam>(token);
	EXPECT_ANY_THROW(decoded.has_issuer());
	EXPECT_ANY_THROW(decoded.has_subject());
	EXPECT_ANY_THROW(decoded.has_audience());
	EXPECT_ANY_THROW(decoded.has_expires_at());
	EXPECT_ANY_THROW(decoded.has_not_before());
	EXPECT_ANY_THROW(decoded.has_issued_at());
	EXPECT_ANY_THROW(decoded.has_id());

	EXPECT_ANY_THROW(decoded.get_issuer());
	EXPECT_ANY_THROW(decoded.get_subject());
	EXPECT_ANY_THROW(decoded.get_audience());
	EXPECT_ANY_THROW(decoded.get_expires_at());
	EXPECT_ANY_THROW(decoded.get_not_before());
	EXPECT_ANY_THROW(decoded.get_issued_at());
	EXPECT_ANY_THROW(decoded.get_id());
}

TYPED_TEST(ClaimTest, RegisteredHeaderPresenceRejectsWrongTypes) {
	auto token = jwt::create<TypeParam>()
					 .set_header_claim("alg", typename TypeParam::value_type(static_cast<int64_t>(1)))
					 .set_header_claim("typ", typename TypeParam::value_type(static_cast<int64_t>(1)))
					 .set_header_claim("cty", typename TypeParam::value_type(static_cast<int64_t>(1)))
					 .set_header_claim("kid", typename TypeParam::value_type(static_cast<int64_t>(1)))
					 .sign(jwt::algorithm::none{});
	auto decoded = jwt::decode<TypeParam>(token);

	EXPECT_ANY_THROW(decoded.has_algorithm());
	EXPECT_ANY_THROW(decoded.has_type());
	EXPECT_ANY_THROW(decoded.has_content_type());
	EXPECT_ANY_THROW(decoded.has_key_id());
}

TYPED_TEST(ClaimTest, SetArray) {
	std::vector<int64_t> vect = {100, 20, 10};
	auto token = jwt::create<TypeParam>()
					 .set_payload_claim("test", jwt::basic_claim<TypeParam>(vect.begin(), vect.end()))
					 .sign(jwt::algorithm::none{});
	EXPECT_EQ(token, "eyJhbGciOiJub25lIn0.eyJ0ZXN0IjpbMTAwLDIwLDEwXX0.");
}

TYPED_TEST(ClaimTest, SetObject) {
	std::istringstream iss{"{\"api-x\": [1]}"};
	jwt::basic_claim<TypeParam> object;
	iss >> object;
	EXPECT_EQ(object.get_type(), jwt::json::type::object);

	auto token = jwt::create<TypeParam>().set_payload_claim("namespace", object).sign(jwt::algorithm::hs256("test"));
	EXPECT_EQ(token,
			  "eyJhbGciOiJIUzI1NiJ9.eyJuYW1lc3BhY2UiOnsiYXBpLXgiOlsxXX19.F8I6I2RcSF98bKa0IpIz09fRZtHr1CWnWKx2za-tFQA");
}

TYPED_TEST(ClaimTest, EmptyToken) {
	ASSERT_NO_THROW(jwt::create<TypeParam>().sign(jwt::algorithm::none{}));
	auto token = jwt::create<TypeParam>().sign(jwt::algorithm::none{});
	EXPECT_EQ(token, "eyJhbGciOiJub25lIn0.e30.");
}

TYPED_TEST(ClaimTest, SetAlgorithm) {
	ASSERT_NO_THROW(jwt::create<TypeParam>().set_algorithm("test").sign(jwt::algorithm::none{}));
	auto token = jwt::create<TypeParam>().set_algorithm("test").sign(jwt::algorithm::none{});

	ASSERT_NO_THROW(jwt::decode<TypeParam>(token));
	auto decoded_token = jwt::decode<TypeParam>(token);
	EXPECT_EQ(decoded_token.get_algorithm(), "test");
}

TYPED_TEST(ClaimTest, AsInt) {
	jwt::basic_claim<TypeParam> c(typename TypeParam::value_type(static_cast<int64_t>(10)));
	EXPECT_EQ(c.as_integer(), 10);
}

TYPED_TEST(ClaimTest, AsDate) {
	jwt::basic_claim<TypeParam> c(typename TypeParam::value_type(static_cast<int64_t>(10)));
	EXPECT_EQ(c.as_date(), std::chrono::system_clock::from_time_t(10));
}

// RFC 8259 Sections 3-7 define JSON values, objects, arrays, numbers, and strings.
TYPED_TEST(ClaimTest, JsonTraitPrimitiveAndContainerConversions) {
	typename TypeParam::value_type boolean_value;
	ASSERT_TRUE(TypeParam::parse(boolean_value, "true"));
	EXPECT_EQ(TypeParam::get_type(boolean_value), jwt::json::type::boolean);
	EXPECT_TRUE(TypeParam::as_boolean(boolean_value));

	typename TypeParam::value_type integer_value;
	ASSERT_TRUE(TypeParam::parse(integer_value, "42"));
	EXPECT_EQ(TypeParam::get_type(integer_value), jwt::json::type::integer);
	EXPECT_EQ(TypeParam::as_integer(integer_value), 42);
	EXPECT_THROW(TypeParam::as_boolean(integer_value), std::bad_cast);

	typename TypeParam::value_type number_value;
	ASSERT_TRUE(TypeParam::parse(number_value, "42.5"));
	EXPECT_EQ(TypeParam::get_type(number_value), jwt::json::type::number);
	EXPECT_DOUBLE_EQ(TypeParam::as_number(number_value), 42.5);
	EXPECT_THROW(TypeParam::as_integer(number_value), std::bad_cast);

	typename TypeParam::value_type string_value;
	ASSERT_TRUE(TypeParam::parse(string_value, R"("line\n\"quoted\"-\u20AC")"));
	EXPECT_EQ(TypeParam::get_type(string_value), jwt::json::type::string);
	EXPECT_EQ(TypeParam::as_string(string_value), "line\n\"quoted\"-\xE2\x82\xAC");
	EXPECT_THROW(TypeParam::as_boolean(string_value), std::bad_cast);

	typename TypeParam::value_type array_value;
	ASSERT_TRUE(TypeParam::parse(array_value, "[1, 2]"));
	EXPECT_EQ(TypeParam::get_type(array_value), jwt::json::type::array);
	EXPECT_EQ(TypeParam::as_array(array_value).size(), 2);

	typename TypeParam::value_type object_value;
	ASSERT_TRUE(TypeParam::parse(object_value, R"({"key":"value"})"));
	EXPECT_EQ(TypeParam::get_type(object_value), jwt::json::type::object);
	EXPECT_EQ(TypeParam::as_string(TypeParam::as_object(object_value).at("key")), "value");

	typename TypeParam::value_type null_value;
	ASSERT_TRUE(TypeParam::parse(null_value, "null"));
	EXPECT_THROW(TypeParam::get_type(null_value), std::logic_error);
}

TEST(ClaimTest, PicoJSONTraitsAccessorsThrow) {
	jwt::traits::kazuho_picojson::value_type val;
	EXPECT_THROW(jwt::traits::kazuho_picojson::as_array(val), std::bad_cast);
	EXPECT_THROW(jwt::traits::kazuho_picojson::as_boolean(val), std::bad_cast);
	EXPECT_THROW(jwt::traits::kazuho_picojson::as_integer(val), std::bad_cast);
	EXPECT_THROW(jwt::traits::kazuho_picojson::as_number(val), std::bad_cast);
	EXPECT_THROW(jwt::traits::kazuho_picojson::as_object(val), std::bad_cast);
	EXPECT_THROW(jwt::traits::kazuho_picojson::as_string(val), std::bad_cast);
	EXPECT_THROW(jwt::traits::kazuho_picojson::get_type(val), std::logic_error);
}

TEST(ClaimTest, PicoJSONTraitsAsBool) {
	jwt::traits::kazuho_picojson::value_type val(true);
	EXPECT_EQ(jwt::traits::kazuho_picojson::as_boolean(val), true);
	EXPECT_EQ(jwt::traits::kazuho_picojson::get_type(val), jwt::json::type::boolean);
}

TEST(ClaimTest, PicoJSONTraitsAsDouble) {
	jwt::traits::kazuho_picojson::value_type val(10.0);
	EXPECT_EQ(jwt::traits::kazuho_picojson::as_number(val), (int)10);
	EXPECT_EQ(jwt::traits::kazuho_picojson::get_type(val), jwt::json::type::number);
}

TEST(ClaimTest, MapOfClaim) {
	using map = jwt::details::map_of_claims<jwt::traits::kazuho_picojson>;
	EXPECT_THROW(map::parse_claims(R"##(__ not json __)##"), jwt::error::invalid_json_exception);
	const map claims{
		map::parse_claims(R"##({ "array": [1], "string" : "hello world", "number": 9.9, "bool": true})##")};

	EXPECT_TRUE(claims.has_claim("array"));
	EXPECT_TRUE(claims.has_claim("string"));
	EXPECT_TRUE(claims.has_claim("number"));
	EXPECT_TRUE(claims.has_claim("bool"));
	EXPECT_FALSE(claims.has_claim("__missing__"));

	EXPECT_EQ(map::basic_claim_t{claims.get_claim("array").as_array().at(0)}.as_integer(), (int)1);
	EXPECT_EQ(claims.get_claim("string").as_string(), "hello world");
	EXPECT_EQ(claims.get_claim("number").as_number(), 9.9);
	EXPECT_EQ(claims.get_claim("bool").as_boolean(), true);
	EXPECT_THROW(claims.get_claim("__missing__"), jwt::error::claim_not_present_exception);
}
