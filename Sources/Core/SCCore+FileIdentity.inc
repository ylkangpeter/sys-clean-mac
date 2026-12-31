#pragma mark - Timestamp functions

SCFileTimestamp SCFileTimestampMake(
    int64_t seconds,
    int32_t nanoseconds)
{
    SCFileTimestamp timestamp;

    timestamp.seconds = seconds;
    timestamp.nanoseconds = nanoseconds;

    return timestamp;
}

BOOL SCFileTimestampIsValid(SCFileTimestamp timestamp)
{
    return timestamp.nanoseconds >= 0
        && timestamp.nanoseconds < 1000000000;
}

BOOL SCFileTimestampEqual(
    SCFileTimestamp left,
    SCFileTimestamp right)
{
    return left.seconds == right.seconds
        && left.nanoseconds == right.nanoseconds;
}

NSDate * _Nullable
SCDateFromFileTimestamp(SCFileTimestamp timestamp)
{
    if (!SCFileTimestampIsValid(timestamp)) {
        return nil;
    }

    NSTimeInterval interval =
        (NSTimeInterval)timestamp.seconds
        + ((NSTimeInterval)timestamp.nanoseconds
           / 1000000000.0);

    return [NSDate dateWithTimeIntervalSince1970:interval];
}

#pragma mark - SCFileIdentity

@implementation SCFileIdentity

- (nullable instancetype)
    initWithDeviceID:(uint64_t)deviceID
               inode:(uint64_t)inode
            ownerUID:(uint32_t)ownerUID
                mode:(uint32_t)mode
           linkCount:(uint64_t)linkCount
        logicalBytes:(uint64_t)logicalBytes
      allocatedBytes:(nullable NSNumber *)allocatedBytes
    modificationTime:(SCFileTimestamp)modificationTime
          changeTime:(SCFileTimestamp)changeTime
           birthTime:(SCFileTimestamp)birthTime
        hasBirthTime:(BOOL)hasBirthTime
           fileFlags:(uint32_t)fileFlags
            fileKind:(SCFileKind)fileKind
{
    self = [super init];

    if (self != nil) {
        if (!SCValidFileKind(fileKind)) {
            return nil;
        }

        if (!SCFileTimestampIsValid(modificationTime) ||
            !SCFileTimestampIsValid(changeTime)) {
            return nil;
        }

        if (hasBirthTime &&
            !SCFileTimestampIsValid(birthTime)) {
            return nil;
        }

        if (allocatedBytes != nil &&
            !SCUnsignedIntegerNumber(allocatedBytes)) {
            return nil;
        }

        _deviceID = deviceID;
        _inode = inode;
        _ownerUID = ownerUID;
        _mode = mode;
        _linkCount = linkCount;
        _logicalBytes = logicalBytes;

        _allocatedBytes = allocatedBytes != nil
            ? @(allocatedBytes.unsignedLongLongValue)
            : nil;

        _modificationTime = modificationTime;
        _changeTime = changeTime;

        _birthTime = hasBirthTime
            ? birthTime
            : SCFileTimestampMake(0, 0);

        _hasBirthTime = hasBirthTime;
        _fileFlags = fileFlags;
        _fileKind = fileKind;
    }

    return self;
}

- (BOOL)isSameFileAsIdentity:(SCFileIdentity *)other
{
    // Model subclasses may override readonly getters. They are not immutable
    // snapshots even when their inherited copyWithZone returns self.
    if (object_getClass(self) != SCFileIdentity.class ||
        object_getClass(other) != SCFileIdentity.class) {
        return NO;
    }

    return self.deviceID == other.deviceID
        && self.inode == other.inode;
}

- (BOOL)matchesSnapshot:(SCFileIdentity *)other
{
    if (![self isSameFileAsIdentity:other]) {
        return NO;
    }

    if (self.ownerUID != other.ownerUID ||
        self.mode != other.mode ||
        self.linkCount != other.linkCount ||
        self.logicalBytes != other.logicalBytes ||
        self.fileFlags != other.fileFlags ||
        self.fileKind != other.fileKind ||
        self.hasBirthTime != other.hasBirthTime) {
        return NO;
    }

    if (!SCFileTimestampEqual(
            self.modificationTime,
            other.modificationTime)) {
        return NO;
    }

    if (!SCFileTimestampEqual(
            self.changeTime,
            other.changeTime)) {
        return NO;
    }

    if (self.hasBirthTime &&
        !SCFileTimestampEqual(
            self.birthTime,
            other.birthTime)) {
        return NO;
    }

    NSNumber *left = self.allocatedBytes;
    NSNumber *right = other.allocatedBytes;

    if ((left == nil) != (right == nil)) {
        return NO;
    }

    if (left != nil &&
        ![left isEqualToNumber:right]) {
        return NO;
    }

    return YES;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end
