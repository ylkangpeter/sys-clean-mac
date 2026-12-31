#import "SCThresholdSettingsView.h"
#import "SCLocalization.h"
#import "SCLanguage.h"

@interface SCThresholdSettingsView ()
@property(nonatomic, strong) NSTextField *largeLabel;
@property(nonatomic, strong) NSTextField *duplicateLabel;
@property(nonatomic, strong) NSTextField *largeField;
@property(nonatomic, strong) NSTextField *duplicateField;
@property(nonatomic, strong) NSStepper *largeStepper;
@property(nonatomic, strong) NSStepper *duplicateStepper;
@property(nonatomic, strong) NSTextField *feedback;
@property(nonatomic, strong) NSButton *saveButton;
@end

@implementation SCThresholdSettingsView
- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _largeLabel = [NSTextField labelWithString:@""];
        _duplicateLabel = [NSTextField labelWithString:@""];
        _largeField = [NSTextField new];
        _duplicateField = [NSTextField new];
        _largeStepper = [NSStepper new];
        _duplicateStepper = [NSStepper new];
        for (NSStepper *stepper in @[_largeStepper, _duplicateStepper]) {
            stepper.minValue = 1; stepper.maxValue = 102400; stepper.increment = 1;
            stepper.target = self; stepper.action = @selector(stepChanged:);
        }
        [_largeField.widthAnchor constraintEqualToConstant:90].active = YES;
        [_duplicateField.widthAnchor constraintEqualToConstant:90].active = YES;
        NSStackView *large = [NSStackView stackViewWithViews:@[_largeLabel, _largeField, _largeStepper]];
        NSStackView *duplicate = [NSStackView stackViewWithViews:@[_duplicateLabel, _duplicateField, _duplicateStepper]];
        for (NSStackView *row in @[large, duplicate]) {
            row.orientation = NSUserInterfaceLayoutOrientationHorizontal;
            row.alignment = NSLayoutAttributeCenterY; row.spacing = 8;
        }
        _feedback = [NSTextField wrappingLabelWithString:@""];
        _feedback.textColor = NSColor.secondaryLabelColor;
        _saveButton = [NSButton buttonWithTitle:@"" target:self action:@selector(save:)];
        NSStackView *stack = [NSStackView stackViewWithViews:@[large, duplicate, _saveButton, _feedback]];
        stack.orientation = NSUserInterfaceLayoutOrientationVertical;
        stack.alignment = NSLayoutAttributeLeading; stack.spacing = 8;
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:stack];
        [NSLayoutConstraint activateConstraints:@[
            [stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
            [stack.trailingAnchor constraintLessThanOrEqualToAnchor:self.trailingAnchor],
            [stack.topAnchor constraintEqualToAnchor:self.topAnchor],
            [stack.bottomAnchor constraintLessThanOrEqualToAnchor:self.bottomAnchor]
        ]];
        [self updateLanguage];
    }
    return self;
}
- (void)updateLanguage {
    self.largeLabel.stringValue = SCBilingual(@"大文件阈值（MiB）", @"Large files (MiB)");
    self.duplicateLabel.stringValue = SCBilingual(@"重复文件阈值（MiB）", @"Duplicate files (MiB)");
    self.largeField.accessibilityLabel = self.largeLabel.stringValue;
    self.duplicateField.accessibilityLabel = self.duplicateLabel.stringValue;
    self.largeStepper.accessibilityLabel = self.largeLabel.stringValue;
    self.duplicateStepper.accessibilityLabel = self.duplicateLabel.stringValue;
    self.saveButton.title = SCBilingual(@"保存", @"Save");
    self.feedback.stringValue = SCBilingual(@"请输入 1–102400 的整数。", @"Enter integers from 1 to 102400.");
}
- (void)setLargeMiB:(NSInteger)largeMiB duplicateMiB:(NSInteger)duplicateMiB {
    self.largeField.integerValue = largeMiB; self.largeStepper.integerValue = largeMiB;
    self.duplicateField.integerValue = duplicateMiB; self.duplicateStepper.integerValue = duplicateMiB;
}
- (void)stepChanged:(NSStepper *)sender {
    NSTextField *field = sender == self.largeStepper ? self.largeField : self.duplicateField;
    field.integerValue = sender.integerValue;
}
- (void)save:(id)sender {
    (void)sender;
    NSInteger values[2]; NSArray<NSTextField *> *fields = @[self.largeField, self.duplicateField];
    for (NSUInteger i = 0; i < fields.count; i++) {
        NSScanner *scanner = [NSScanner scannerWithString:fields[i].stringValue];
        if (![scanner scanInteger:&values[i]] || !scanner.isAtEnd || values[i] < 1 || values[i] > 102400) {
            self.feedback.textColor = NSColor.systemRedColor;
            self.feedback.stringValue = SCBilingual(@"请输入 1–102400 的整数。", @"Enter integers from 1 to 102400.");
            return;
        }
    }
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    [defaults setInteger:values[0] forKey:@"SCLargeMB"];
    [defaults setInteger:values[1] forKey:@"SCDuplicateMB"];
    [self setLargeMiB:values[0] duplicateMiB:values[1]];
    self.feedback.textColor = NSColor.secondaryLabelColor;
    self.feedback.stringValue = SCBilingual(@"已保存。", @"Saved.");
    if (self.valuesSaved) self.valuesSaved(values[0], values[1]);
}
@end
