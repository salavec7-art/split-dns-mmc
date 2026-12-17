using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace SplitDns
{
    public static class DnsResponseProbe
    {
        private const int Timeout = 2500;

        public sealed class Result
        {
            public string Server { get; set; }
            public string Transport { get; set; }
            public bool Recursion { get; set; }
            public bool Authoritative { get; set; }
            public string Code { get; set; }
            public string Name { get; set; }
            public string Type { get; set; }
            public string Section { get; set; }
            public uint? Ttl { get; set; }
            public uint? Serial { get; set; }
            public string Data { get; set; }
        }

        private static readonly Dictionary<ushort, string> Types = new Dictionary<ushort, string>
        {
            { 1, "A" }, { 2, "NS" }, { 5, "CNAME" }, { 6, "SOA" }, { 12, "PTR" },
            { 15, "MX" }, { 16, "TXT" }, { 28, "AAAA" }, { 33, "SRV" }, { 35, "NAPTR" },
            { 39, "DNAME" }, { 41, "OPT" }, { 257, "CAA" }
        };

        public static Result[] Run(string[] servers, string name, string type)
        {
            ushort qtype = Types.Where(pair => pair.Value == type.ToUpperInvariant()).Select(pair => pair.Key).FirstOrDefault();
            if (qtype == 0)
                throw new ArgumentException("Select a supported DNS record type.");
            var ascii = new System.Globalization.IdnMapping().GetAscii(name.Trim().TrimEnd('.'));
            var owner = EncodeName(ascii);
            var replies = new ConcurrentBag<Result>();
            Parallel.ForEach(servers, new ParallelOptions { MaxDegreeOfParallelism = 12 }, server =>
            {
                foreach (bool tcp in new[] { false, true })
                    foreach (bool recurse in new[] { false, true })
                        foreach (var row in Query(server, owner, qtype, tcp, recurse))
                            replies.Add(row);
            });
            return replies.OrderBy(row => row.Server, StringComparer.OrdinalIgnoreCase).ThenBy(row => row.Transport)
                .ThenBy(row => row.Recursion).ThenBy(row => row.Section).ThenBy(row => row.Name).ToArray();
        }

        private static byte[] EncodeName(string name)
        {
            using (var bytes = new MemoryStream())
            {
                foreach (string label in name.Split('.'))
                {
                    if (label.Length == 0 || label.Length > 63)
                        throw new ArgumentException("Enter a valid DNS name.");
                    bytes.WriteByte((byte)label.Length);
                    byte[] data = Encoding.ASCII.GetBytes(label);
                    bytes.Write(data, 0, data.Length);
                }
                bytes.WriteByte(0);
                if (bytes.Length > 255)
                    throw new ArgumentException("Enter a valid DNS name.");
                return bytes.ToArray();
            }
        }

        private static Result[] Query(string server, byte[] owner, ushort type, bool tcp, bool recurse)
        {
            var result = new Result { Server = server, Transport = tcp ? "TCP" : "UDP", Recursion = recurse };
            try
            {
                var id = new byte[2];
                using (var random = RandomNumberGenerator.Create())
                    random.GetBytes(id);
                byte[] request = new byte[] { id[0], id[1], recurse ? (byte)1 : (byte)0, 0, 0, 1, 0, 0, 0, 0, 0, 0 }
                    .Concat(owner).Concat(new[] { (byte)(type >> 8), (byte)type, (byte)0, (byte)1 }).ToArray();
                IPAddress address;
                if (!IPAddress.TryParse(server, out address))
                    address = Dns.GetHostAddresses(server).First();
                byte[] reply = Exchange(address, request, tcp);
                return Parse(reply, id, result);
            }
            catch (Exception error)
            {
                var socketError = error as SocketException;
                result.Code = socketError == null ? "Not verified" : socketError.SocketErrorCode.ToString();
                result.Data = error.Message;
                return new[] { result };
            }
        }

        private static byte[] Exchange(IPAddress address, byte[] request, bool tcp)
        {
            var endpoint = new IPEndPoint(address, 53);
            if (!tcp)
            {
                using (var client = new UdpClient(address.AddressFamily))
                {
                    client.Client.ReceiveTimeout = Timeout;
                    client.Connect(endpoint);
                    client.Send(request, request.Length);
                    return client.Receive(ref endpoint);
                }
            }
            using (var client = new TcpClient(address.AddressFamily))
            {
                var pending = client.BeginConnect(address, 53, null, null);
                using (var wait = pending.AsyncWaitHandle)
                    if (!wait.WaitOne(Timeout))
                        throw new SocketException((int)SocketError.TimedOut);
                client.EndConnect(pending);
                using (var stream = client.GetStream())
                {
                    stream.ReadTimeout = stream.WriteTimeout = Timeout;
                    stream.WriteByte((byte)(request.Length >> 8));
                    stream.WriteByte((byte)request.Length);
                    stream.Write(request, 0, request.Length);
                    var header = ReadExactly(stream, 2);
                    return ReadExactly(stream, header[0] * 256 + header[1]);
                }
            }
        }

        private static byte[] ReadExactly(Stream stream, int count)
        {
            var bytes = new byte[count];
            int total = 0;
            while (total < count)
            {
                int read = stream.Read(bytes, total, count - total);
                if (read == 0)
                    throw new EndOfStreamException();
                total += read;
            }
            return bytes;
        }

        private static Result[] Parse(byte[] packet, byte[] id, Result query)
        {
            if (packet.Length < 12 || packet[0] != id[0] || packet[1] != id[1] || (packet[2] & 128) == 0)
                throw new InvalidDataException("Invalid DNS response.");
            string[] codes = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED" };
            int code = packet[3] & 15;
            query.Code = code < codes.Length ? codes[code] : "RCODE " + code;
            query.Authoritative = (packet[2] & 4) != 0;
            if ((packet[2] & 2) != 0)
            {
                query.Code += " · TC";
                return new[] { query };
            }
            int position = 4;
            int questions = Read16(packet, ref position);
            int[] counts = { Read16(packet, ref position), Read16(packet, ref position), Read16(packet, ref position) };
            for (int index = 0; index < questions; index++)
            {
                ReadName(packet, ref position);
                position += 4;
            }
            var rows = new List<Result>();
            string[] sections = { "Answer", "Authority", "Additional" };
            for (int section = 0; section < sections.Length; section++)
                for (int index = 0; index < counts[section]; index++)
                {
                    string owner = ReadName(packet, ref position);
                    ushort type = Read16(packet, ref position);
                    Read16(packet, ref position);
                    uint ttl = Read32(packet, ref position);
                    int length = Read16(packet, ref position);
                    int end = position + length;
                    if (end > packet.Length)
                        throw new InvalidDataException("Invalid DNS record length.");
                    if (type != 41)
                    {
                        string typeName;
                        uint? serial;
                        string data = ReadData(packet, position, end, type, out serial);
                        rows.Add(new Result
                        {
                            Server = query.Server, Transport = query.Transport, Recursion = query.Recursion,
                            Code = query.Code, Name = owner, Type = Types.TryGetValue(type, out typeName) ? typeName : "TYPE" + type,
                            Section = sections[section], Authoritative = query.Authoritative, Ttl = ttl, Serial = serial, Data = data
                        });
                    }
                    position = end;
                }
            return rows.Count == 0 ? new[] { query } : rows.ToArray();
        }

        private static string ReadData(byte[] packet, int start, int end, ushort type, out uint? serial)
        {
            serial = null;
            int position = start;
            string data;
            switch (type)
            {
                case 1:
                case 28:
                    int size = type == 1 ? 4 : 16;
                    if (end - start != size)
                        throw new InvalidDataException("Invalid DNS address record.");
                    return new IPAddress(packet.Skip(start).Take(size).ToArray()).ToString();
                case 2: case 5: case 12: case 39: data = ReadName(packet, ref position); break;
                case 15: data = Read16(packet, ref position) + " " + ReadName(packet, ref position); break;
                case 33:
                    data = Read16(packet, ref position) + " " + Read16(packet, ref position) + " " +
                        Read16(packet, ref position) + " " + ReadName(packet, ref position);
                    break;
                case 6:
                    data = ReadName(packet, ref position) + " " + ReadName(packet, ref position);
                    serial = Read32(packet, ref position);
                    data += " " + serial + " " + Read32(packet, ref position) + " " + Read32(packet, ref position) +
                        " " + Read32(packet, ref position) + " " + Read32(packet, ref position);
                    break;
                case 16:
                    var strings = new List<string>();
                    while (position < end)
                        strings.Add(ReadText(packet, ref position, end));
                    data = string.Join(" ", strings);
                    break;
                case 35:
                    data = Read16(packet, ref position) + " " + Read16(packet, ref position) + " " +
                        ReadText(packet, ref position, end) + " " + ReadText(packet, ref position, end) + " " +
                        ReadText(packet, ref position, end) + " " + ReadName(packet, ref position);
                    break;
                default: return BitConverter.ToString(packet, start, end - start);
            }
            if (position != end)
                throw new InvalidDataException("Invalid DNS record data.");
            return data;
        }

        private static string ReadText(byte[] packet, ref int position, int end)
        {
            int length = packet[position++];
            if (position + length > end)
                throw new InvalidDataException("Invalid DNS character string.");
            string text = Encoding.UTF8.GetString(packet, position, length);
            position += length;
            return "\"" + text + "\"";
        }

        private static string ReadName(byte[] packet, ref int position)
        {
            var names = new List<string>();
            int cursor = position;
            int hops = 0;
            int length = 0;
            bool jumped = false;
            while (true)
            {
                byte size = packet[cursor++];
                if ((size & 192) == 192)
                {
                    int next = (size & 63) * 256 + packet[cursor++];
                    if (++hops > 128 || next >= cursor - 2)
                        throw new InvalidDataException("Invalid DNS name pointer.");
                    if (!jumped)
                        position = cursor;
                    jumped = true;
                    cursor = next;
                    continue;
                }
                if (size == 0)
                    break;
                length += size + 1;
                if (size > 63 || cursor + size > packet.Length || length > 254)
                    throw new InvalidDataException("Invalid DNS response name.");
                names.Add(Encoding.ASCII.GetString(packet, cursor, size));
                cursor += size;
            }
            if (!jumped)
                position = cursor;
            return string.Join(".", names) + ".";
        }

        private static ushort Read16(byte[] packet, ref int position)
        {
            return (ushort)(packet[position++] * 256 + packet[position++]);
        }

        private static uint Read32(byte[] packet, ref int position)
        {
            return ((uint)Read16(packet, ref position) << 16) | Read16(packet, ref position);
        }
    }
}
