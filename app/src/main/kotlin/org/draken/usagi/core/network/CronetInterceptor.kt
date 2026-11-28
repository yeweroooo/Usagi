package org.draken.usagi.core.network

import android.content.Context
import android.util.Log
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dagger.hilt.android.qualifiers.ApplicationContext
import okhttp3.Cookie
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.chromium.net.CronetEngine
import org.chromium.net.UrlRequest
import org.chromium.net.UrlResponseInfo
import org.draken.usagi.core.network.cookies.MutableCookieJar
import org.draken.usagi.core.prefs.AppSettings
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.inject.Inject
import javax.inject.Provider
import javax.inject.Singleton

/**
 * Hybrid Cronet interceptor: request ke domain yang terdaftar di
 * [AppSettings.cronetDomains] akan di-eksekusi via Cronet (Chrome network stack)
 * sehingga TLS fingerprint-nya sama dengan browser dan tidak terdeteksi sebagai
 * bot oleh Cloudflare. Request lain tetap lewat OkHttp seperti biasa.
 *
 * Cookie (termasuk cf_clearance) tetap di-share: Cookie header di-inject dari
 * [MutableCookieJar] saat request, dan Set-Cookie dari response disimpan kembali
 * ke jar.
 */
@Singleton
class CronetInterceptor
	@Inject
	constructor(
		@ApplicationContext private val contextProvider: Provider<Context>,
		private val settings: AppSettings,
		private val cookieJar: MutableCookieJar,
	) : Interceptor {
		companion object {
			private const val TAG = "CronetInterceptor"
			private val RESTRICTED_HEADERS =
				setOf(
					"host",
					"connection",
					"content-length",
					"transfer-encoding",
					"cookie",
					"content-type",
				)
			private const val REQUEST_TIMEOUT_SECONDS = 60L
			private const val MAX_REDIRECTS = 10
			private const val MAX_PRESIZE_BYTES = 256L * 1024 * 1024
			private const val READ_BUFFER_SIZE = 64 * 1024
			private const val THREAD_POOL_SIZE = 4

			private val daemonThreadFactory =
				ThreadFactory { r ->
					Thread(r, "cronet-callback").apply { isDaemon = true }
				}
		}

		@Volatile
		private var cronetEngine: CronetEngine? = null

		@Volatile
		private var executor: ExecutorService = newExecutor()

		init {
			// Shutdown engine (native resource) saat app di-background (H5)
			ProcessLifecycleOwner.get().lifecycle.addObserver(
				object : DefaultLifecycleObserver {
					override fun onStop(owner: LifecycleOwner) {
						shutdownEngine()
					}
				},
			)
		}

		private fun newExecutor(): ExecutorService = Executors.newFixedThreadPool(THREAD_POOL_SIZE, daemonThreadFactory)

		private fun getExecutor(): ExecutorService =
			executor.let { ex ->
				if (ex.isShutdown) {
					synchronized(this) {
						executor.takeIf { !it.isShutdown } ?: newExecutor().also { executor = it }
					}
				} else {
					ex
				}
			}

		private fun shutdownEngine() {
			synchronized(this) {
				cronetEngine?.shutdown()
				cronetEngine = null
			}
			executor.shutdown()
		}

		/** Warm up CronetEngine di background saat app start (H4). */
		fun warmUp() {
			getExecutor().execute {
				runCatching { getEngine() }
			}
		}

		private fun getEngine(): CronetEngine =
			cronetEngine ?: synchronized(this) {
				cronetEngine ?: CronetEngine
					.Builder(contextProvider.get())
					.enableHttp2(true)
					.enableQuic(false)
					.build()
					.also { cronetEngine = it }
			}

		private fun shouldUseCronet(host: String): Boolean {
			val domains = settings.cronetDomains
			return domains.any { host == it || host.endsWith(".$it") }
		}

		override fun intercept(chain: Interceptor.Chain): Response {
			val request = chain.request()
			if (!shouldUseCronet(request.url.host)) {
				return chain.proceed(request)
			}
			// Buffer body SEKALI: dipakai untuk Cronet dan untuk fallback OkHttp (H3),
			// jadi fallback tidak mengkonsumsi body yang sudah di-read
			val bodyBytes = request.body?.let { body -> okio.Buffer().also { body.writeTo(it) }.readByteArray() }
			return try {
				executeViaCronet(request, bodyBytes)
			} catch (e: SocketTimeoutException) {
				throw e // N1: timeout harus dilaporkan ke user, jangan di-fallback
			} catch (e: Exception) {
				Log.w(TAG, "Cronet request failed, fallback to OkHttp: ${request.url}", e) // N2
				val fallbackRequest =
					if (bodyBytes != null) {
						request
							.newBuilder()
							.method(request.method, bodyBytes.toRequestBody(request.body?.contentType()))
							.build()
					} else {
						request
					}
				chain.proceed(fallbackRequest)
			}
		}

		private fun executeViaCronet(
			request: Request,
			bodyBytes: ByteArray?,
		): Response {
			val engine = getEngine()
			val url = request.url.toString()

			// Kumpulkan response body via Cronet callback.
			// Di-pre-size dari Content-Length kalau ada (H1, hindari grow 3x)
			var bodyStream = ByteArrayOutputStream()
			val responseInfo = arrayOfNulls<UrlResponseInfo>(1)
			val errorHolder = arrayOfNulls<Throwable>(1)
			val latch = java.util.concurrent.CountDownLatch(1)
			val redirectCount = AtomicInteger(0)

			val callback =
				object : UrlRequest.Callback() {
					override fun onRedirectReceived(
						request: UrlRequest,
						info: UrlResponseInfo,
						newLocationUrl: String,
					) {
						if (redirectCount.incrementAndGet() > MAX_REDIRECTS) {
							errorHolder[0] = IOException("Too many redirects (> $MAX_REDIRECTS): $url") // H2
							latch.countDown()
							request.cancel()
						} else {
							request.followRedirect()
						}
					}

					override fun onResponseStarted(
						request: UrlRequest,
						info: UrlResponseInfo,
					) {
						responseInfo[0] = info
						val contentLength = info.allHeaders["Content-Length"]?.firstOrNull()?.toLongOrNull()
						if (contentLength != null && contentLength in 1..MAX_PRESIZE_BYTES) {
							bodyStream = ByteArrayOutputStream(contentLength.toInt())
						}
						// Heap buffer cukup untuk response kecil (M2); hindari allocateDirect per request
						request.read(ByteBuffer.allocate(READ_BUFFER_SIZE))
					}

					override fun onReadCompleted(
						request: UrlRequest,
						info: UrlResponseInfo,
						byteBuffer: ByteBuffer,
					) {
						byteBuffer.flip()
						val bytes = ByteArray(byteBuffer.remaining())
						byteBuffer.get(bytes)
						bodyStream.write(bytes)
						byteBuffer.clear()
						request.read(byteBuffer)
					}

					override fun onSucceeded(
						request: UrlRequest,
						info: UrlResponseInfo,
					) {
						responseInfo[0] = info
						latch.countDown()
					}

					override fun onFailed(
						request: UrlRequest,
						info: UrlResponseInfo?,
						error: org.chromium.net.CronetException,
					) {
						errorHolder[0] = error
						latch.countDown()
					}

					override fun onCanceled(
						request: UrlRequest,
						info: UrlResponseInfo?,
					) {
						errorHolder[0] = IOException("Request canceled")
						latch.countDown()
					}
				}

			val builder = engine.newUrlRequestBuilder(url, callback, getExecutor())

			// Copy headers dari OkHttp request, kecuali yang di-restrict / di-handle manual
			request.headers.forEach { (name, value) ->
				if (name.lowercase() !in RESTRICTED_HEADERS) {
					builder.addHeader(name, value)
				}
			}

			// Inject cookie dari CookieJar (termasuk cf_clearance)
			val cookies = cookieJar.loadForRequest(request.url)
			if (cookies.isNotEmpty()) {
				builder.addHeader("Cookie", cookies.joinToString("; ") { "${it.name}=${it.value}" })
			}

			// Set HTTP method dan body
			when (request.method) {
				"GET" -> {
					builder.setHttpMethod("GET")
				}

				"HEAD" -> {
					builder.setHttpMethod("HEAD")
				}

				"POST" -> {
					builder.setHttpMethod("POST")
					if (bodyBytes != null) {
						builder.addHeader("Content-Type", request.body?.contentType()?.toString() ?: "application/octet-stream")
						builder.setUploadDataProvider(
							object : org.chromium.net.UploadDataProvider() {
								private var offset = 0

								override fun getLength(): Long = bodyBytes.size.toLong()

								override fun read(
									uploadDataSink: org.chromium.net.UploadDataSink,
									byteBuffer: ByteBuffer,
								) {
									val chunk = minOf(byteBuffer.remaining(), bodyBytes.size - offset)
									byteBuffer.put(bodyBytes, offset, chunk)
									offset += chunk
									uploadDataSink.onReadSucceeded(offset >= bodyBytes.size)
								}

								override fun rewind(uploadDataSink: org.chromium.net.UploadDataSink) {
									offset = 0
									uploadDataSink.onRewindSucceeded()
								}
							},
							getExecutor(),
						)
					}
				}

				else -> {
					builder.setHttpMethod(request.method)
				}
			}

			val urlRequest = builder.build()
			urlRequest.start()
			val finished = latch.await(REQUEST_TIMEOUT_SECONDS, TimeUnit.SECONDS)
			urlRequest.cancel()

			if (!finished) {
				throw SocketTimeoutException("Cronet request timed out after ${REQUEST_TIMEOUT_SECONDS}s: $url")
			}
			errorHolder[0]?.let { throw it }

			val info = responseInfo[0] ?: throw IOException("No response from Cronet")
			val statusCode = info.httpStatusCode
			val headersBuilder = okhttp3.Headers.Builder()
			info.allHeaders.forEach { (name, values) ->
				values.forEach { value -> headersBuilder.add(name, value) }
			}
			val responseHeaders = headersBuilder.build()

			// Simpan Set-Cookie dari response Cronet ke CookieJar
			val responseCookies = Cookie.parseAll(request.url, responseHeaders)
			if (responseCookies.isNotEmpty()) {
				cookieJar.saveFromResponse(request.url, responseCookies)
			}

			val responseBodyBytes = bodyStream.toByteArray()
			val contentType = responseHeaders["Content-Type"]?.toMediaTypeOrNull()

			return Response
				.Builder()
				.request(request)
				.protocol(Protocol.HTTP_2)
				.code(statusCode)
				.message(if (statusCode in 200..299) "OK" else "Error")
				.headers(responseHeaders)
				.body(responseBodyBytes.toResponseBody(contentType))
				.build()
		}
	}
