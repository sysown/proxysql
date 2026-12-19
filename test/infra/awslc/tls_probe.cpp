#include <openssl/base.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>

#if !defined(PROXYSQL40) || !defined(OPENSSL_IS_AWSLC)
#error "This probe requires the ProxySQL 4.0 tier and AWS-LC headers"
#endif

namespace {

using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using Connection = std::unique_ptr<SSL, decltype(&SSL_free)>;

void require(bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        ERR_print_errors_fp(stderr);
        std::exit(EXIT_FAILURE);
    }
}

bool retryable(int error) {
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

bool handshake(SSL* client, SSL* server) {
    for (int attempt = 0; attempt < 1000; ++attempt) {
        for (SSL* ssl : {client, server}) {
            if (!SSL_is_init_finished(ssl)) {
                const int result = SSL_do_handshake(ssl);
                if (result != 1 && !retryable(SSL_get_error(ssl, result))) {
                    return false;
                }
            }
        }
        if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) {
            return true;
        }
    }
    return false;
}

void transfer(SSL* sender, SSL* receiver) {
    std::string payload(64 * 1024, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(i % 251);
    }

    size_t written = 0;
    std::string received;
    bool saw_partial_write = false;
    bool saw_want_write = false;
    bool saw_pending = false;
    std::array<char, 1024> buffer {};
    for (int attempt = 0; attempt < 1000 && received.size() < payload.size(); ++attempt) {
        if (written < payload.size()) {
            const int remaining = static_cast<int>(payload.size() - written);
            const int count = SSL_write(sender, payload.data() + written, remaining);
            if (count > 0) {
                saw_partial_write |= count < remaining;
                written += count;
            } else {
                const int error = SSL_get_error(sender, count);
                require(retryable(error), "SSL_write failed");
                saw_want_write |= error == SSL_ERROR_WANT_WRITE;
            }
        }
        const int count = SSL_read(receiver, buffer.data(), buffer.size());
        if (count > 0) {
            received.append(buffer.data(), count);
            saw_pending |= SSL_pending(receiver) > 0 && SSL_has_pending(receiver);
        } else {
            require(retryable(SSL_get_error(receiver, count)), "SSL_read failed");
        }
    }
    require(written == payload.size() && received == payload, "TLS payload mismatch");
    require(saw_partial_write && saw_want_write && saw_pending,
            "The transfer did not exercise partial writes, WANT_WRITE and buffered reads");
}

void shutdown(SSL* client, SSL* server) {
    for (int attempt = 0; attempt < 1000; ++attempt) {
        bool both_closed = true;
        for (SSL* ssl : {client, server}) {
            constexpr int closed = SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN;
            if ((SSL_get_shutdown(ssl) & closed) != closed) {
                const int result = SSL_shutdown(ssl);
                require(result >= 0 || retryable(SSL_get_error(ssl, result)), "TLS shutdown failed");
                both_closed = false;
            }
        }
        if (both_closed) {
            return;
        }
    }
    require(false, "TLS close_notify was not received");
}

void probe(int version, const char* cert, const char* key, bool reject_hostname) {
    Context client_context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    Context server_context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    require(client_context && server_context, "Could not create TLS contexts");
    for (SSL_CTX* context : {client_context.get(), server_context.get()}) {
        require(SSL_CTX_set_min_proto_version(context, version) &&
                SSL_CTX_set_max_proto_version(context, version), "Could not set TLS version");
        if (version == TLS1_2_VERSION) {
            require(SSL_CTX_set_cipher_list(context, "ECDHE-RSA-AES128-GCM-SHA256"),
                    "Could not set the TLS 1.2 cipher");
        } else {
            require(SSL_CTX_set_ciphersuites(context, "TLS_AES_128_GCM_SHA256"),
                    "Could not set the TLS 1.3 cipher");
        }
    }

    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_PEER, nullptr);
    require(SSL_CTX_load_verify_locations(client_context.get(), cert, nullptr),
            "Could not trust the test certificate");
    require(SSL_CTX_use_certificate_file(server_context.get(), cert, SSL_FILETYPE_PEM) &&
            SSL_CTX_use_PrivateKey_file(server_context.get(), key, SSL_FILETYPE_PEM) &&
            SSL_CTX_check_private_key(server_context.get()), "Could not install the TLS key pair");

    Connection client(SSL_new(client_context.get()), SSL_free);
    Connection server(SSL_new(server_context.get()), SSL_free);
    require(client && server, "Could not create TLS connections");
    require(SSL_set1_host(client.get(), reject_hostname ? "wrong.example" : "localhost"),
            "Could not set the verification hostname");

    BIO* client_bio = nullptr;
    BIO* server_bio = nullptr;
    require(BIO_new_bio_pair(&client_bio, 4096, &server_bio, 4096) == 1,
            "Could not create the transport");
    SSL_set_bio(client.get(), client_bio, client_bio);
    SSL_set_bio(server.get(), server_bio, server_bio);
    SSL_set_connect_state(client.get());
    SSL_set_accept_state(server.get());
    SSL_set_mode(client.get(), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    const bool connected = handshake(client.get(), server.get());
    if (reject_hostname) {
        require(!connected && SSL_get_verify_result(client.get()) == X509_V_ERR_HOSTNAME_MISMATCH,
                "TLS did not reject the hostname mismatch");
        std::puts("Certificate hostname mismatch rejected");
        return;
    }
    require(connected && SSL_get_verify_result(client.get()) == X509_V_OK, "Verified handshake failed");
    const char* cipher = version == TLS1_2_VERSION ?
        "ECDHE-RSA-AES128-GCM-SHA256" : "TLS_AES_128_GCM_SHA256";
    require(std::string(SSL_get_cipher(client.get())) == cipher, "Unexpected TLS cipher");
    transfer(client.get(), server.get());
    shutdown(client.get(), server.get());
    std::printf("%s: verified handshake, nonblocking I/O and close_notify passed\n",
                SSL_get_version(client.get()));
}

} // namespace

int main(int argc, char** argv) {
    require(argc == 3, "Usage: tls_probe CERT KEY");
    std::puts(OpenSSL_version(OPENSSL_VERSION));
    Context context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    require(context != nullptr, "Could not create the DH probe context");
    std::printf("SSL_CTX_set_dh_auto returned %ld\n", SSL_CTX_set_dh_auto(context.get(), 1L));
    probe(TLS1_2_VERSION, argv[1], argv[2], false);
    probe(TLS1_3_VERSION, argv[1], argv[2], false);
    probe(TLS1_3_VERSION, argv[1], argv[2], true);
}
