#include "jwt-cpp/jwt.h"

#include <openssl/x509.h>

#ifndef LIBRESSL_VERSION_NUMBER
#error "This test expects LibreSSL headers!"
#endif

int main() {
	jwt::date date;
	X509_free(X509_new());
	return 0;
}
