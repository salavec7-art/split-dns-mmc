using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Management.Automation;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;


namespace SplitDns
{
    public static class AdReplication
    {
        private const uint ForceKerberos = 4;

        public static void Synchronize(string source, string destination, string partition, PSCredential credential)
        {
            source = ControllerName(source);
            destination = ControllerName(destination);
            if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Choose a domain controller other than the source.");
            Guid sourceDsa = ReadDsaGuid(source, credential);
            IntPtr identity = IntPtr.Zero;
            IntPtr binding = IntPtr.Zero;
            try
            {
                if (credential != null)
                {
                    IntPtr password = Marshal.SecureStringToGlobalAllocUnicode(credential.Password);
                    try
                    {
                        Check(DsMakePasswordCredentials(credential.UserName, null, password, out identity),
                            "Prepare AD credentials", destination);
                    }
                    finally { Marshal.ZeroFreeGlobalAllocUnicode(password); }
                }

                // The explicit LDAP SPN requests mutual authentication for this AD DS controller.
                Check(DsBindWithSpnEx(destination, null, identity, "ldap/" + destination, ForceKerberos, out binding),
                    "Bind to AD with Kerberos", destination);
                Check(DsReplicaSync(binding, partition, ref sourceDsa, 0), "Replicate AD partition", destination);
            }
            finally
            {
                if (binding != IntPtr.Zero)
                    DsUnBind(ref binding);
                if (identity != IntPtr.Zero)
                    DsFreePasswordCredentials(identity);
            }
        }

        private static string ControllerName(string name)
        {
            name = name.TrimEnd('.');
            if (Uri.CheckHostName(name) != UriHostNameType.Dns)
                throw new ArgumentException("Enter the DNS name of the domain controller.");
            if (!name.Contains("."))
                name = Dns.GetHostEntry(name).HostName.TrimEnd('.');
            if (!name.Contains(".") || Uri.CheckHostName(name) != UriHostNameType.Dns)
                throw new ArgumentException("The domain controller's fully qualified DNS name could not be determined.");
            return name;
        }

        private static Guid ReadDsaGuid(string source, PSCredential credential)
        {
            using (var connection = OpenLdap(source, credential))
            {
                var dsa = ReadBaseAttribute(connection, "", "dsServiceName") as string;
                if (string.IsNullOrEmpty(dsa))
                    throw new InvalidOperationException("The source controller did not return its NTDS Settings name.");
                var guid = ReadBaseAttribute(connection, dsa, "objectGUID") as byte[];
                if (guid == null || guid.Length != 16)
                    throw new InvalidOperationException("The source controller did not return a valid NTDS Settings GUID.");
                return new Guid(guid);
            }
        }

        public static string[] ReadForestControllers(string server, PSCredential credential)
        {
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                var configuration = ReadBaseAttribute(connection, "", "configurationNamingContext") as string;
                if (string.IsNullOrEmpty(configuration))
                    throw new InvalidOperationException("The server did not return an AD configuration partition.");
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var pages = new PageResultRequestControl(250);
                var query = new SearchRequest("CN=Sites," + configuration, "(objectClass=nTDSDSA)", SearchScope.Subtree, "distinguishedName");
                query.Controls.Add(pages);
                do
                {
                    var reply = (SearchResponse)connection.SendRequest(query);
                    foreach (SearchResultEntry entry in reply.Entries)
                    {
                        int comma = entry.DistinguishedName.IndexOf(',');
                        if (comma < 0)
                            continue;
                        var name = ReadBaseAttribute(connection, entry.DistinguishedName.Substring(comma + 1), "dNSHostName") as string;
                        if (!string.IsNullOrWhiteSpace(name))
                            names.Add(name.TrimEnd('.'));
                    }
                    PageResultResponseControl page = null;
                    foreach (DirectoryControl control in reply.Controls)
                        if (control is PageResultResponseControl)
                            page = (PageResultResponseControl)control;
                    if (page == null)
                        throw new InvalidOperationException("The server did not return the complete DC inventory.");
                    pages.Cookie = page.Cookie;
                } while (pages.Cookie.Length > 0);
                if (names.Count == 0)
                    throw new InvalidOperationException("The forest DC inventory is empty.");
                return new List<string>(names).ToArray();
            }
        }

        public static string[] ReadDnsMovePartitions(string server, PSCredential credential)
        {
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                var domain = ReadBaseAttribute(connection, "", "defaultNamingContext") as string;
                var forest = ReadBaseAttribute(connection, "", "rootDomainNamingContext") as string;
                if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(forest))
                    throw new InvalidOperationException("AD did not return the domain and forest naming contexts.");
                var host = ReadBaseAttribute(connection, "", "dnsHostName") as string;
                return new[] { "DC=DomainDnsZones," + domain, "DC=ForestDnsZones," + forest, domain, host };
            }
        }

        public sealed class DnsSecurityEntry
        {
            public string Account { get; internal set; }
            public string Sid { get; internal set; }
            public string Rule { get; internal set; }
            public string Rights { get; internal set; }
            public bool Inherited { get; internal set; }
        }

        public static DnsSecurityEntry[] ReadDnsNodeSecurity(string server, string zoneDn, string owner, PSCredential credential)
        {
            const string escapedCharacters = ",+\\<>;=\"";
            var escaped = new System.Text.StringBuilder();
            for (int index = 0; index < owner.Length; index++)
            {
                char value = owner[index];
                if (value == '\0') { escaped.Append("\\00"); continue; }
                if (escapedCharacters.IndexOf(value) >= 0 || index == 0 && value == '#' ||
                    value == ' ' && (index == 0 || index == owner.Length - 1))
                    escaped.Append('\\');
                escaped.Append(value);
            }
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                var query = new SearchRequest("DC=" + escaped + "," + zoneDn, "(objectClass=dnsNode)",
                    SearchScope.Base, "nTSecurityDescriptor");
                query.Controls.Add(new SecurityDescriptorFlagControl(SecurityMasks.Owner | SecurityMasks.Dacl));
                var reply = (SearchResponse)connection.SendRequest(query);
                var attribute = reply.Entries.Count == 1 ? reply.Entries[0].Attributes["nTSecurityDescriptor"] : null;
                if (attribute == null || attribute.Count != 1)
                    throw new InvalidOperationException("The DNS node security descriptor could not be read.");
                var descriptor = new RawSecurityDescriptor((byte[])attribute.GetValues(typeof(byte[]))[0], 0);
                var rows = new List<DnsSecurityEntry>();
                if (descriptor.Owner != null)
                    rows.Add(new DnsSecurityEntry { Rule = "Owner", Sid = descriptor.Owner.Value, Account = AccountName(descriptor.Owner) });
                if (descriptor.DiscretionaryAcl != null)
                    foreach (GenericAce entry in descriptor.DiscretionaryAcl)
                    {
                        var ace = entry as QualifiedAce;
                        if (ace == null || ace.SecurityIdentifier == null)
                            continue;
                        rows.Add(new DnsSecurityEntry
                        {
                            Rule = ace.AceQualifier.ToString(), Sid = ace.SecurityIdentifier.Value,
                            Account = AccountName(ace.SecurityIdentifier),
                            Rights = ((System.DirectoryServices.ActiveDirectoryRights)ace.AccessMask).ToString(),
                            Inherited = (ace.AceFlags & AceFlags.Inherited) != 0
                        });
                    }
                return rows.ToArray();
            }
        }

        private static string AccountName(System.Security.Principal.SecurityIdentifier sid)
        {
            try { return sid.Translate(typeof(System.Security.Principal.NTAccount)).Value; }
            catch (System.Security.Principal.IdentityNotMappedException) { return sid.Value; }
        }

        public sealed class DnsZonePartition
        {
            public string Partition { get; internal set; }
            public bool Hosted { get; internal set; }
            public string ZoneId { get; internal set; }
            public string[] InProgress { get; internal set; }
            public int UnattributedMarkers { get; internal set; }
            public string Error { get; internal set; }
        }

        public static DnsZonePartition[] ReadDnsMoveState(string server, string zone, string[] partitions, PSCredential credential)
        {
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                var root = (SearchResponse)connection.SendRequest(new SearchRequest("", "(objectClass=*)",
                    SearchScope.Base, "namingContexts"));
                if (root.Entries.Count != 1 || root.Entries[0].Attributes["namingContexts"] == null)
                    throw new InvalidOperationException("AD did not return the server's naming contexts.");
                var hosted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string context in root.Entries[0].Attributes["namingContexts"].GetValues(typeof(string)))
                    hosted.Add(context);
                var results = new List<DnsZonePartition>();
                for (int index = 0; index < partitions.Length; index++)
                {
                    string partition = partitions[index];
                    var result = new DnsZonePartition { Partition = partition, Hosted = hosted.Contains(partition),
                        InProgress = new string[0] };
                    results.Add(result);
                    if (!result.Hosted)
                        continue;
                    string container = (index == 2 ? "CN=MicrosoftDNS,CN=System," : "CN=MicrosoftDNS,") + partition;
                    try { ReadDnsMoveContainer(connection, container, zone, result); }
                    catch (DirectoryOperationException error)
                    {
                        if (result.ZoneId != null || error.Response == null || error.Response.ResultCode != ResultCode.NoSuchObject)
                            result.Error = error.Message;
                    }
                    catch (LdapException error) { result.Error = error.Message; }
                    catch (InvalidOperationException error) { result.Error = error.Message; }
                }
                return results.ToArray();
            }
        }

        private static void ReadDnsMoveContainer(LdapConnection connection, string container, string zone, DnsZonePartition result)
        {
            const string markerFilter = "(|(dc=..InProgress-*)(name=..InProgress-*))";
            string escaped = zone.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");
            var markers = new List<string>();
            foreach (var entry in SearchDnsMoveObjects(connection, container,
                "(|(&(objectClass=dnsZone)(!(dNSTombstoned=TRUE))(dc=" + escaped + "))" + markerFilter + ")", SearchScope.OneLevel))
            {
                var nameAttribute = entry.Attributes["name"];
                var dcAttribute = entry.Attributes["dc"];
                string objectName = nameAttribute == null ? "" : Convert.ToString(nameAttribute[0]);
                string name = dcAttribute == null ? objectName : Convert.ToString(dcAttribute[0]);
                if (objectName.StartsWith("..InProgress-", StringComparison.OrdinalIgnoreCase))
                    name = objectName;
                if (string.Equals(name, zone, StringComparison.OrdinalIgnoreCase))
                {
                    var guidAttribute = entry.Attributes["objectGUID"];
                    var guid = guidAttribute == null || guidAttribute.Count != 1
                        ? null : guidAttribute.GetValues(typeof(byte[]))[0] as byte[];
                    if (guid == null || guid.Length != 16 || result.ZoneId != null)
                        throw new InvalidOperationException("The DNS zone object in AD could not be identified uniquely.");
                    result.ZoneId = new Guid(guid).ToString();
                    foreach (var marker in SearchDnsMoveObjects(connection, entry.DistinguishedName, markerFilter, SearchScope.Subtree))
                        markers.Add(marker.DistinguishedName);
                }
                else if (name.StartsWith("..InProgress-", StringComparison.OrdinalIgnoreCase))
                {
                    string suffix = name.Substring("..InProgress-".Length);
                    if (suffix.EndsWith(zone, StringComparison.OrdinalIgnoreCase))
                    {
                        string prefix = suffix.Substring(0, suffix.Length - zone.Length);
                        if (prefix.Length == 0 || System.Text.RegularExpressions.Regex.IsMatch(prefix, @"\A[0-9a-f{}-]+\z",
                            System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                        {
                            markers.Add(entry.DistinguishedName);
                            continue;
                        }
                    }
                    result.UnattributedMarkers++;
                }
            }
            result.InProgress = markers.ToArray();
        }

        private static IEnumerable<SearchResultEntry> SearchDnsMoveObjects(LdapConnection connection, string container,
            string filter, SearchScope scope)
        {
            var request = new SearchRequest(container, filter, scope, "dc", "name", "objectGUID");
            var page = new PageResultRequestControl(250);
            request.Controls.Add(page);
            do
            {
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                    yield return entry;
                PageResultResponseControl result = null;
                foreach (DirectoryControl control in response.Controls)
                    if (control is PageResultResponseControl)
                        result = (PageResultResponseControl)control;
                if (result == null)
                    throw new InvalidOperationException("AD did not return a complete list of DNS move objects.");
                page.Cookie = result.Cookie;
            } while (page.Cookie.Length > 0);
        }

        private static LdapConnection OpenLdap(string server, PSCredential credential)
        {
            var identifier = new LdapDirectoryIdentifier(server, 389, true, false);
            var connection = new LdapConnection(identifier);
            try
            {
                connection.AuthType = AuthType.Kerberos;
                connection.Timeout = TimeSpan.FromSeconds(15);
                connection.SessionOptions.ProtocolVersion = 3;
                connection.SessionOptions.Signing = true;
                connection.SessionOptions.Sealing = true;
                connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                if (credential != null)
                    connection.Credential = new NetworkCredential(credential.UserName, credential.Password);
                connection.Bind();
                return connection;
            }
            catch
            {
                connection.Dispose();
                throw;
            }
        }

        // AD leftovers cleanup: deletes exactly the objects of the backup, one by one, children first, without the
        // tree-delete control. An object that is not in the backup (created after the last check) is never deleted:
        // its parent's delete is refused as "not allowed on a non-leaf" and the cleanup stops there. A stop leaves only
        // objects of the backup deleted, all of them in the Recycle Bin. Returns the number deleted; an already gone object is skipped.
        // AD supports no assertion control (RFC 4528), so "delete only if it is still this object" cannot be one operation.
        // Instead every step that a concurrent move could slip through is detected:
        //  - before the delete, the DN read by GUID must still be the DN of the backup;
        //  - the delete names the object by that DN, not by GUID: the server resolves the name at the moment of the delete,
        //    so an object moved in between is not followed to its new place (the delete misses and the cleanup stops);
        //  - after the delete, the GUID must be in the Recycle Bin: if it is still live, the object deleted under that DN
        //    was another one (it is in the Recycle Bin too) and the cleanup stops with both named.
        public static int DeleteBackedUpObjects(string server, string[] guidsChildrenFirst, string[] namesChildrenFirst, PSCredential credential)
        {
            if (guidsChildrenFirst == null || guidsChildrenFirst.Length == 0)
                throw new ArgumentException("No objects to delete.");
            if (namesChildrenFirst == null || namesChildrenFirst.Length != guidsChildrenFirst.Length)
                throw new ArgumentException("Every object to delete needs its DN from the backup.");
            var guids = new List<string>();
            foreach (var text in guidsChildrenFirst)
                guids.Add(new Guid(text).ToString());
            int deleted = 0;
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                for (int index = 0; index < guids.Count; index++)
                {
                    string guid = guids[index];
                    string expected = namesChildrenFirst[index];
                    string current = ReadDistinguishedName(connection, "<GUID=" + guid + ">", false);
                    if (string.IsNullOrEmpty(current))
                        continue;
                    if (!SameDistinguishedName(current, expected))
                        throw StopDelete(guid, "it was moved or renamed after the check (backup: " + expected + "; now: " + current + ")", deleted, guids.Count, null);
                    try
                    {
                        connection.SendRequest(new DeleteRequest(current));
                    }
                    catch (DirectoryOperationException error)
                    {
                        var code = error.Response == null ? ResultCode.Other : error.Response.ResultCode;
                        if (code == ResultCode.NotAllowedOnNonLeaf)
                            throw StopDelete(guid, "it has a child that is not in the backup", deleted, guids.Count, error);
                        if (code != ResultCode.NoSuchObject)
                            throw StopDelete(guid, error.Message, deleted, guids.Count, error);
                        // Nothing under that DN any more: gone (someone deleted it) or moved away just now.
                        string moved = ReadDistinguishedName(connection, "<GUID=" + guid + ">", false);
                        if (!string.IsNullOrEmpty(moved))
                            throw StopDelete(guid, "it was moved or renamed after the check (backup: " + expected + "; now: " + moved + ")", deleted, guids.Count, error);
                        continue;
                    }
                    string still = ReadDistinguishedName(connection, "<GUID=" + guid + ">", false);
                    if (!string.IsNullOrEmpty(still))
                        throw StopDelete(guid, "another object was deleted under its DN " + current + " (it is in the Recycle Bin); this object is now " + still,
                            deleted, guids.Count, null);
                    deleted++;
                }
            }
            return deleted;
        }

        private static InvalidOperationException StopDelete(string guid, string why, int deleted, int total, Exception inner)
        {
            return new InvalidOperationException("Deletion stopped at the object " + guid + ": " + why +
                ". Deleted before the stop: " + deleted + " of " + total + ".", inner);
        }
        // DN compare as Format-AdMetaDnKey does: escaped and raw line feeds of CNF/DEL names, case.
        private static bool SameDistinguishedName(string left, string right)
        {
            if (left == null || right == null)
                return false;
            return string.Equals(left.Replace("\\0A", "\n").Replace("\\0a", "\n"), right.Replace("\\0A", "\n").Replace("\\0a", "\n"),
                StringComparison.OrdinalIgnoreCase);
        }

        // Live (DN), Deleted (in the Recycle Bin) or Missing (tombstone lifetime passed or never existed).
        public static string ReadObjectState(string server, string guid, PSCredential credential)
        {
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                string live = ReadDistinguishedName(connection, "<GUID=" + guid + ">", false);
                if (!string.IsNullOrEmpty(live))
                    return "Live:" + live;
                return string.IsNullOrEmpty(ReadDistinguishedName(connection, "<GUID=" + guid + ">", true)) ? "Missing" : "Deleted";
            }
        }

        // Restores a deleted object from the AD Recycle Bin to its old name: the parent must be live first.
        public static void RestoreDeleted(string server, string guid, string distinguishedName, PSCredential credential)
        {
            using (var connection = OpenLdap(ControllerName(server), credential))
            {
                var request = new ModifyRequest("<GUID=" + guid + ">", new DirectoryAttributeModification[]
                {
                    new DirectoryAttributeModification { Name = "isDeleted", Operation = DirectoryAttributeOperation.Delete },
                    Replace("distinguishedName", distinguishedName)
                });
                request.Controls.Add(new ShowDeletedControl());
                connection.SendRequest(request);
            }
        }

        private static DirectoryAttributeModification Replace(string attribute, string value)
        {
            var change = new DirectoryAttributeModification { Name = attribute, Operation = DirectoryAttributeOperation.Replace };
            change.Add(value);
            return change;
        }

        private static string ReadDistinguishedName(LdapConnection connection, string name, bool deleted)
        {
            var request = new SearchRequest(name, "(objectClass=*)", SearchScope.Base, "distinguishedName", "isDeleted");
            if (deleted)
                request.Controls.Add(new ShowDeletedControl());
            try
            {
                var reply = (SearchResponse)connection.SendRequest(request);
                if (reply.Entries.Count != 1)
                    return null;
                var flag = reply.Entries[0].Attributes["isDeleted"];
                bool isDeleted = flag != null && flag.Count == 1 &&
                    string.Equals((string)flag.GetValues(typeof(string))[0], "TRUE", StringComparison.OrdinalIgnoreCase);
                return isDeleted == deleted ? reply.Entries[0].DistinguishedName : null;
            }
            catch (DirectoryOperationException error)
            {
                if (error.Response != null && error.Response.ResultCode == ResultCode.NoSuchObject)
                    return null;
                throw;
            }
        }

        private static object ReadBaseAttribute(LdapConnection connection, string distinguishedName, string attribute)
        {
            var request = new SearchRequest(distinguishedName, "(objectClass=*)", SearchScope.Base, attribute);
            var reply = (SearchResponse)connection.SendRequest(request);
            if (reply.Entries.Count != 1)
                return null;
            var values = reply.Entries[0].Attributes[attribute];
            if (values == null || values.Count != 1)
                return null;
            return values.GetValues(attribute == "objectGUID" ? typeof(byte[]) : typeof(string))[0];
        }

        private static void Check(uint result, string operation, string destination)
        {
            if (result != 0)
            {
                var error = new Win32Exception(unchecked((int)result));
                throw new Win32Exception(error.NativeErrorCode, DnsText.Get(operation) + " (" + destination + "): " + error.Message +
                    " [0x" + result.ToString("X8") + "]");
            }
        }

        [DllImport("ntdsapi.dll", EntryPoint = "DsMakePasswordCredentialsW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint DsMakePasswordCredentials(string user, string domain, IntPtr password, out IntPtr identity);

        [DllImport("ntdsapi.dll", ExactSpelling = true)]
        private static extern void DsFreePasswordCredentials(IntPtr identity);

        [DllImport("ntdsapi.dll", EntryPoint = "DsBindWithSpnExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint DsBindWithSpnEx(string controller, string domain, IntPtr identity, string spn, uint flags, out IntPtr binding);

        [DllImport("ntdsapi.dll", EntryPoint = "DsReplicaSyncW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint DsReplicaSync(IntPtr binding, string partition, ref Guid source, uint options);

        [DllImport("ntdsapi.dll", EntryPoint = "DsUnBindW", ExactSpelling = true)]
        private static extern uint DsUnBind(ref IntPtr binding);
    }
}
