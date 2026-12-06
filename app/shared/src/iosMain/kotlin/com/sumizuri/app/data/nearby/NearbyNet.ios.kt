@file:OptIn(ExperimentalForeignApi::class)

package com.sumizuri.app.data.nearby

import com.sumizuri.app.data.pair.isHomeAddress
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDH
import kotlinx.cinterop.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import platform.darwin.freeifaddrs
import platform.darwin.getifaddrs
import platform.darwin.ifaddrs
import platform.posix.*
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource
import platform.posix.accept as acceptSocket
import platform.posix.close as closeSocket
import platform.posix.connect as connectSocket
import platform.posix.send as sendSocket

// How long a device may take to connect.
private const val ConnectMs = 8_000

// How long a connection may stay quiet, which covers a person who takes a while to allow a pairing.
private const val QuietMs = 150_000

// How often the waits look up to see whether they should stop.
private const val TickMs = 1_000

// The largest beacon read.
private const val BeaconBytes = 2048

actual val nearbySupported: Boolean = true

actual fun holdBeacons(): () -> Unit = {}

// The address of this device on the home network, and the mask of that network, both with the first part highest.
private class HomeFace(val ip: UInt, val mask: UInt)

// Listens for devices on a free port, and for beacons on the shared port when it can have it.
actual fun openNearbyNet(): NearbyNet? {
    val face = homeFace() ?: return null
    val server = socket(AF_INET, SOCK_STREAM, 0)
    if (server < 0) return null
    option(server, SO_REUSEADDR)
    if (!bindTo(server, 0) || listen(server, 8) != 0) {
        closeSocket(server)
        return null
    }
    val port = boundPort(server)
    val beacons = socket(AF_INET, SOCK_DGRAM, 0)
    if (beacons < 0) {
        closeSocket(server)
        return null
    }
    option(beacons, SO_REUSEADDR)
    option(beacons, SO_REUSEPORT)
    option(beacons, SO_BROADCAST)
    val hears = bindTo(beacons, BeaconPort)
    return BsdNet(server, beacons, hears, face, "${dotted(face.ip)}:$port")
}

private class BsdNet(
    private val server: Int,
    private val beacons: Int,
    private val hears: Boolean,
    private val face: HomeFace,
    override val address: String,
) : NearbyNet {
    @Volatile
    private var closed = false

    private var swept = TimeSource.Monotonic.markNow() - SweepEvery

    // An iPhone may not be handed what is sent to everyone, so it asks the others to answer it directly.
    override val wantsReplies: Boolean = true

    override val heard: Flow<HeardBeacon> = flow {
        if (!hears) return@flow
        while (!closed) {
            currentCoroutineContext().ensureActive()
            if (!ready(beacons, POLLIN, TickMs)) continue
            val beacon = readBeacon(beacons) ?: continue
            emit(beacon)
        }
    }.flowOn(Dispatchers.IO)

    override suspend fun accept(): NearbyPipe = withContext(Dispatchers.IO) {
        while (true) {
            ensureActive()
            if (closed) throw NearbyProblem(NearbyFault.Broken)
            if (!ready(server, POLLIN, TickMs)) continue
            val pipe = acceptOne(server)
            if (pipe != null) return@withContext pipe
        }
        @Suppress("UNREACHABLE_CODE")
        throw NearbyProblem(NearbyFault.Broken)
    }

    override suspend fun connect(address: String): NearbyPipe = withContext(Dispatchers.IO) {
        val host = address.substringBefore(':')
        val port = address.substringAfter(':').toInt()
        val ip = numbered(host) ?: throw NearbyProblem(NearbyFault.Broken)
        val fd = socket(AF_INET, SOCK_STREAM, 0)
        if (fd < 0) throw NearbyProblem(NearbyFault.Broken)
        if (!connectWithin(fd, ip, port)) {
            closeSocket(fd)
            throw NearbyProblem(NearbyFault.Broken)
        }
        BsdPipe(fd, host)
    }

    // Broadcast is held back on an iPhone without a leave from Apple, so the beacon also goes to each address of the network in turn.
    override suspend fun announce(beacon: ByteArray, hosts: Collection<String>) = withContext(Dispatchers.IO) {
        val direct = hosts.mapNotNull { numbered(it) }.toMutableSet()
        direct += UInt.MAX_VALUE
        if (swept.elapsedNow() >= SweepEvery) {
            swept = TimeSource.Monotonic.markNow()
            val mask = face.mask or 0xFFFFFF00u
            val first = face.ip and mask
            val last = first or mask.inv()
            var next = first + 1u
            while (next < last) {
                if (next != face.ip) direct += next
                next++
            }
        }
        for (target in direct) {
            if (closed) break
            sendBeacon(beacons, beacon, target)
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        closeSocket(server)
        closeSocket(beacons)
    }
}

// The least time between two rounds over every address, so a burst of answers does not repeat it.
private val SweepEvery = 1500.milliseconds

// Frames on a socket, each its length in four bytes and then its bytes.
private class BsdPipe(private val fd: Int, override val host: String) : NearbyPipe {
    @Volatile
    private var closed = false
    private val writing = Mutex()

    init {
        // A write to a device that is gone fails instead of ending the app.
        option(fd, SO_NOSIGPIPE)
        option(fd, SO_KEEPALIVE)
        memScoped {
            val wait = alloc<timeval>()
            wait.tv_sec = (QuietMs / 1000).convert()
            wait.tv_usec = 0
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, wait.ptr, sizeOf<timeval>().convert())
        }
    }

    override suspend fun send(frame: ByteArray) = writing.withLock {
        withContext(Dispatchers.IO) {
            val size = frame.size
            val framed = ByteArray(4 + size)
            for (i in 0..3) framed[i] = (size ushr (24 - 8 * i)).toByte()
            frame.copyInto(framed, 4)
            var done = 0
            framed.usePinned { pinned ->
                while (done < framed.size) {
                    if (closed) throw NearbyProblem(NearbyFault.Broken)
                    val wrote = sendSocket(fd, pinned.addressOf(done), (framed.size - done).convert(), 0).toInt()
                    if (wrote <= 0) throw NearbyProblem(NearbyFault.Broken)
                    done += wrote
                }
            }
        }
    }

    override suspend fun receive(max: Int): ByteArray = withContext(Dispatchers.IO) {
        val head = read(4)
        var size = 0
        for (byte in head) size = (size shl 8) or (byte.toInt() and 0xFF)
        if (size !in 0..max) throw NearbyProblem(NearbyFault.Broken)
        read(size)
    }

    // Reads exactly this many bytes, and gives up when the other device stays quiet too long or the pipe is closed.
    private suspend fun read(count: Int): ByteArray {
        val bytes = ByteArray(count)
        var done = 0
        var quiet = 0
        while (done < count) {
            currentCoroutineContext().ensureActive()
            if (closed || quiet >= QuietMs) throw NearbyProblem(NearbyFault.Broken)
            if (!ready(fd, POLLIN, TickMs)) {
                quiet += TickMs
                continue
            }
            val got = bytes.usePinned { recv(fd, it.addressOf(done), (count - done).convert(), 0).toInt() }
            if (got <= 0) throw NearbyProblem(NearbyFault.Broken)
            done += got
            quiet = 0
        }
        return bytes
    }

    override fun close() {
        if (closed) return
        closed = true
        shutdown(fd, SHUT_RDWR)
        closeSocket(fd)
    }
}

// Turns a switch of a socket on.
private fun option(fd: Int, name: Int) {
    memScoped {
        val on = alloc<IntVar>()
        on.value = 1
        setsockopt(fd, SOL_SOCKET, name, on.ptr, sizeOf<IntVar>().convert())
    }
}

// An address and port as the system takes them, the address with its first part highest.
private fun MemScope.endpoint(ip: UInt, port: Int): sockaddr_in {
    val address = alloc<sockaddr_in>()
    memset(address.ptr, 0, sizeOf<sockaddr_in>().convert())
    address.sin_len = sizeOf<sockaddr_in>().convert()
    address.sin_family = AF_INET.convert()
    address.sin_port = swapped(port.toUShort())
    address.sin_addr.s_addr = swapped(ip)
    return address
}

// The network wants the first part first, and the processor of an iPhone keeps it last.
private fun swapped(value: UShort): UShort = (((value.toInt() and 0xFF) shl 8) or (value.toInt() shr 8)).toUShort()

private fun swapped(value: UInt): UInt =
    (value shl 24) or ((value and 0xFF00u) shl 8) or ((value shr 8) and 0xFF00u) or (value shr 24)

private fun dotted(ip: UInt): String = "${ip shr 24}.${(ip shr 16) and 255u}.${(ip shr 8) and 255u}.${ip and 255u}"

private fun numbered(host: String): UInt? {
    val parts = host.split('.').map { it.toUIntOrNull() ?: return null }
    if (parts.size != 4 || parts.any { it > 255u }) return null
    return parts.fold(0u) { all, part -> (all shl 8) or part }
}

private fun bindTo(fd: Int, port: Int): Boolean = memScoped {
    val any = endpoint(0u, port)
    bind(fd, any.ptr.reinterpret(), sizeOf<sockaddr_in>().convert()) == 0
}

private fun boundPort(fd: Int): Int = memScoped {
    val address = alloc<sockaddr_in>()
    val length = alloc<socklen_tVar>()
    length.value = sizeOf<sockaddr_in>().convert()
    getsockname(fd, address.ptr.reinterpret(), length.ptr)
    swapped(address.sin_port).toInt()
}

// Waits until the socket can be read or written, for at most this long.
private fun ready(fd: Int, event: Int, ms: Int): Boolean = memScoped {
    val waiting = alloc<pollfd>()
    waiting.fd = fd
    waiting.events = event.convert()
    waiting.revents = 0
    poll(waiting.ptr, 1u, ms) > 0 && (waiting.revents.toInt() and POLLNVAL) == 0
}

private fun readBeacon(fd: Int): HeardBeacon? = memScoped {
    val from = alloc<sockaddr_in>()
    val length = alloc<socklen_tVar>()
    length.value = sizeOf<sockaddr_in>().convert()
    val buffer = ByteArray(BeaconBytes)
    val got = buffer.usePinned {
        recvfrom(fd, it.addressOf(0), BeaconBytes.convert(), 0, from.ptr.reinterpret(), length.ptr).toInt()
    }
    if (got <= 0) null else HeardBeacon(dotted(swapped(from.sin_addr.s_addr)), buffer.copyOf(got))
}

// A send that cannot go, such as to an address nobody has, is left alone.
private fun sendBeacon(fd: Int, beacon: ByteArray, ip: UInt) {
    memScoped {
        val to = endpoint(ip, BeaconPort)
        beacon.usePinned {
            sendto(
                fd,
                it.addressOf(0),
                beacon.size.convert(),
                MSG_DONTWAIT,
                to.ptr.reinterpret(),
                sizeOf<sockaddr_in>().convert(),
            )
        }
    }
}

private fun acceptOne(server: Int): NearbyPipe? = memScoped {
    val from = alloc<sockaddr_in>()
    val length = alloc<socklen_tVar>()
    length.value = sizeOf<sockaddr_in>().convert()
    val fd = acceptSocket(server, from.ptr.reinterpret(), length.ptr)
    if (fd < 0) null else BsdPipe(fd, dotted(swapped(from.sin_addr.s_addr)))
}

// Connects without waiting past the time a device may take, then makes the socket wait again as usual.
private fun connectWithin(fd: Int, ip: UInt, port: Int): Boolean = memScoped {
    val flags = fcntl(fd, F_GETFL, 0)
    fcntl(fd, F_SETFL, flags or O_NONBLOCK)
    val to = endpoint(ip, port)
    val started = connectSocket(fd, to.ptr.reinterpret(), sizeOf<sockaddr_in>().convert())
    if (started != 0) {
        if (errno != EINPROGRESS || !ready(fd, POLLOUT, ConnectMs)) return false
        val failure = alloc<IntVar>()
        val length = alloc<socklen_tVar>()
        length.value = sizeOf<IntVar>().convert()
        getsockopt(fd, SOL_SOCKET, SO_ERROR, failure.ptr, length.ptr)
        if (failure.value != 0) return false
    }
    fcntl(fd, F_SETFL, flags)
    true
}

// The Wi-Fi network this device is on, or the one it shares as a hotspot, and never the mobile network.
private fun homeFace(): HomeFace? = memScoped {
    val list = alloc<CPointerVar<ifaddrs>>()
    if (getifaddrs(list.ptr) != 0) return null
    val found = mutableListOf<Pair<String, HomeFace>>()
    var face = list.value
    while (face != null) {
        val entry = face.pointed
        val name = entry.ifa_name?.toKString().orEmpty()
        val address = entry.ifa_addr
        val mask = entry.ifa_netmask
        val home = name.startsWith("en") || name.startsWith("bridge")
        if (home && address != null && mask != null && address.pointed.sa_family.toInt() == AF_INET) {
            val ip = swapped(
                address
                    .reinterpret<sockaddr_in>()
                    .pointed.sin_addr.s_addr,
            )
            if (isHomeAddress("${dotted(ip)}:1")) {
                found += name to HomeFace(
                    ip,
                    swapped(
                        mask
                            .reinterpret<sockaddr_in>()
                            .pointed.sin_addr.s_addr,
                    ),
                )
            }
        }
        face = entry.ifa_next
    }
    freeifaddrs(list.value)
    found.minByOrNull { it.first }?.second
}

// The keys of the system, which give the public key in the X.509 form that Java uses and the shared secret as it comes out.
actual object NearbyKeys {
    private val ecdh get() = CryptographyProvider.Default.get(ECDH)

    actual fun make(): NearbyKeyPair {
        val pair = ecdh.keyPairGenerator(EC.Curve.P256).generateKeyBlocking()
        return NearbyKeyPair(
            pair.privateKey.encodeToByteArrayBlocking(EC.PrivateKey.Format.DER),
            pair.publicKey.encodeToByteArrayBlocking(EC.PublicKey.Format.DER),
        )
    }

    actual fun agree(private: ByteArray, otherPublic: ByteArray): ByteArray? = runCatching {
        val mine = ecdh.privateKeyDecoder(EC.Curve.P256).decodeFromByteArrayBlocking(EC.PrivateKey.Format.DER, private)
        val theirs = ecdh
            .publicKeyDecoder(EC.Curve.P256)
            .decodeFromByteArrayBlocking(EC.PublicKey.Format.DER, otherPublic)
        mine.sharedSecretGenerator().generateSharedSecretToByteArrayBlocking(theirs)
    }.getOrNull()
}
