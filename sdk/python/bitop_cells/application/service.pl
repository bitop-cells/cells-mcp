#!/usr/bin/perl
use 5.010;
use strict;
use warnings;
use IO::Socket::INET;
use POSIX qw(_exit WNOHANG);
use Socket qw(inet_aton inet_ntoa);

# perl /work/service.pl api|web|probe demo-0123456789ab
my ($mode, $project) = @ARGV;
exit 2 unless @ARGV == 2 && $mode =~ /\A(?:api|web|probe)\z/
    && $project =~ /\Ademo-[a-f0-9]{12}\z/;

open STDERR, '>', '/dev/null' or exit 1;
open STDIN, '<', '/dev/null' or exit 1;
binmode STDOUT, ':raw' or exit 1;
%ENV = (PATH => '/work/sample-pg/bin:/usr/bin:/bin', LC_ALL => 'C');
$SIG{PIPE} = 'IGNORE';
$SIG{CHLD} = 'DEFAULT';
$SIG{ALRM} = 'IGNORE';

sub within {
    my ($seconds, $work) = @_;
    my $result = eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm $seconds;
        $work->();
    };
    alarm 0;
    return $result;
}

sub write_all {
    my ($fh, $data) = @_;
    my $offset = 0;
    while ($offset < length $data) {
        my $n = syswrite($fh, $data, length($data) - $offset, $offset);
        die "write\n" unless $n;
        $offset += $n;
    }
}

# Requests end at the blank line. Read replies and query output through EOF
# so an otherwise valid value followed by extra bytes cannot pass.
sub read_bounded {
    my ($fh, $limit, $request) = @_;
    my $data = '';
    while (1) {
        my $n = sysread($fh, $data, $limit + 1 - length($data), length($data));
        die "read\n" unless defined $n;
        die "too long\n" if length($data) > $limit;
        last if !$n || ($request && index($data, "\r\n\r\n") >= 0);
    }
    return $data;
}

sub read_http {
    my ($socket, $request) = @_;
    my ($head, $body) = split /\r\n\r\n/, read_bounded($socket, 4096, $request), 2;
    die "incomplete\n" unless defined $body;
    my ($line, @fields) = split /\r\n/, $head;
    my %headers;
    for my $field (@fields) {
        $field =~ /\A([A-Za-z0-9-]+):[ \t]*([\t\x20-\x7e]*)\z/ or die "header\n";
        my ($name, $value) = (lc($1), $2);
        die "duplicate\n" if exists $headers{$name};
        $headers{$name} = $value;
    }
    die "encoding\n" if exists $headers{'transfer-encoding'} || exists $headers{'content-encoding'};
    die "length\n" if exists $headers{'content-length'} && $headers{'content-length'} ne length($body);
    if ($request) {
        die "request\n" unless $line =~ m{\AGET / HTTP/1\.[01]\z} && $body eq '';
        return 1;
    }
    die "status\n" unless $line =~ m{\AHTTP/1\.[01] 200 [\x20-\x7e]*\z};
    die "type\n" unless ($headers{'content-type'} // '') =~ m{\Atext/plain(?:; *charset=utf-8)?\z}i;
    return $body;
}

# Project DNS gives each permitted destination a virtual loopback address.
sub resolve_private {
    my ($host) = @_;
    my $packed = inet_aton($host) or die "dns\n";
    my $address = inet_ntoa($packed);
    die "address\n" unless $address =~ /\A127\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./;
    return $address;
}

sub fetch {
    my ($host, $port) = @_;
    my $address = $host eq '127.0.0.1' ? $host : resolve_private($host);
    my $socket = IO::Socket::INET->new(
        PeerAddr => $address, PeerPort => $port, Proto => 'tcp', Timeout => 2,
    ) or die "connect\n";
    write_all($socket, "GET / HTTP/1.0\r\nHost: $host:$port\r\nConnection: close\r\n\r\n");
    return read_http($socket, 0);
}

sub query {
    my ($output) = @_;
    my $host = "db.$project.cells.internal";
    my $address = resolve_private($host);
    open STDOUT, '>&', $output or die "redirect\n";
    close $output;
    # Pin libpq to the checked DNS answer. The fixture grants app_read SELECT only.
    exec { 'psql' } 'psql', '-X', '-w', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
        '-d', "host=$host hostaddr=$address port=5432 dbname=app user=app_read "
            . "sslmode=disable gssencmode=disable passfile=/dev/null connect_timeout=2 "
            . "options='-c statement_timeout=1000 -c default_transaction_read_only=on'",
        '-c', 'SELECT value FROM public.sample WHERE id=1;'
        or die "exec\n";
}

sub sample {
    # One child at a time puts DNS and psql under the same wall-clock limit.
    pipe(my $reader, my $writer) or return;
    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        close $reader;
        eval {
            if ($mode eq 'api') {
                query($writer);
            } else {
                write_all($writer, fetch("api.$project.cells.internal", 8000));
            }
            _exit(0);
        };
        _exit(1);
    }
    close $writer;
    my $row = within($mode eq 'api' ? 3 : 4, sub {
        my $data = read_bounded($reader, 33, 0);
        die "upstream\n" unless waitpid($pid, 0) == $pid && $? == 0;
        return $data;
    });
    if (!defined $row && waitpid($pid, WNOHANG) == 0) {
        kill 'KILL', $pid;
        waitpid($pid, 0);
    }
    return unless defined $row && $row =~ /\A[a-f0-9]{32}\n\z/;
    return $mode eq 'api' ? $row : "Cells sample $row";
}

sub reply {
    my ($socket, $status, $body) = @_;
    my $length = length $body;
    write_all($socket, "HTTP/1.0 $status\r\nContent-Type: text/plain\r\n"
        . "Content-Length: $length\r\nConnection: close\r\n\r\n$body");
}

if ($mode eq 'probe') {
    my $body = within(5, sub { fetch('127.0.0.1', 8080) });
    if (defined $body && $body =~ /\ACells sample [a-f0-9]{32}\n\z/) {
        print $body;
        exit 0;
    }
    print "unavailable\n";
    exit 1;
}

my $listener = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1', LocalPort => ($mode eq 'api' ? 8000 : 8080),
    Proto => 'tcp', Listen => 8, ReuseAddr => 1,
) or exit 1;
while (1) {
    my $client = $listener->accept() or do {
        next if $!{EINTR} || $!{ECONNABORTED};
        exit 1;
    };
    my $valid = within(2, sub { read_http($client, 1) });
    my $body = $valid ? sample() : undef;
    within(2, sub {
        return reply($client, '400 Bad Request', "bad request\n") unless $valid;
        return reply($client, '503 Service Unavailable', "unavailable\n") unless defined $body;
        reply($client, '200 OK', $body);
    });
    close $client;
}
